"""Forensic pipeline orchestrator.

Runs the seven stages, enforces evidence integrity gates, persists derived
data and records an auditable analysis run. Original evidence files are only
ever read.
"""

from __future__ import annotations

import secrets
import time
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import AESValidation, AnalysisRun, EvidenceSource, Investigation, User
from ..utils.files import ensure_within
from ..utils.jsonutil import json_safe
from ..utils.timeutils import utcnow
from . import artifact_extractor, artifact_linker, detection_engine, input_loader, normalizer, result_builder, schema_mapper, threat_scoring
from .errors import PipelineError, PipelineInputError

settings = get_settings()

UNSUPPORTED_SUFFIXES = {
    ".img", ".raw", ".dd", ".mem", ".vmem", ".dmp", ".e01", ".001", ".pcap", ".pcapng",
    ".sqlite", ".db", ".xml", ".md",
}


def _evidence_path(evidence: EvidenceSource) -> Path:
    path = (settings.evidence_dir / evidence.storage_path).resolve()
    return ensure_within(settings.evidence_dir, path)


def _run_id(investigation: Investigation) -> str:
    stamp = utcnow().strftime("%Y%m%d%H%M%S%f")
    return f"RUN-{investigation.id:04d}-{stamp}-{secrets.token_hex(3)}"


def _assign_artifact_ids(artifacts: list[dict], investigation: Investigation) -> None:
    for index, artifact in enumerate(artifacts, start=1):
        artifact["artifact_id"] = f"ART-{investigation.id:04d}-{index:04d}"


def _persist_aes_validations(
    db: Session,
    investigation: Investigation,
    artifacts: list[dict],
    evidence_by_public_id: dict[str, EvidenceSource],
) -> int:
    created = 0
    count = db.query(AESValidation).filter(AESValidation.investigation_id == investigation.id).count()
    for artifact in artifacts:
        if artifact.get("artifact_type") != "aes_validation":
            continue
        meta = artifact.get("metadata") or {}
        validation = meta.get("validation") or {}
        evidence = evidence_by_public_id.get(str(artifact.get("source_evidence_id")))
        if not evidence:
            continue
        candidate_id = str(meta.get("candidate_id") or "CAND-UNKNOWN")
        fingerprint = str(meta.get("key_fingerprint") or "")
        existing = db.scalar(
            select(AESValidation).where(
                AESValidation.investigation_id == investigation.id,
                AESValidation.evidence_source_id == evidence.id,
                AESValidation.candidate_id == candidate_id,
                AESValidation.key_fingerprint == fingerprint,
            )
        )
        if existing:
            existing.validation_result = str(validation.get("result") or "error")
            existing.confidence = 1.0 if validation.get("valid") else 0.2
            existing.parameters = json_safe(validation)
            existing.masked_key = str(validation.get("masked_key") or "")
            existing.key_length = int(validation.get("key_length") or 0)
            existing.mode = str(validation.get("mode") or "CBC")
            existing.padding = str(validation.get("padding") or "PKCS7")
            continue
        count += 1
        raw = artifact.get("raw") or {}
        record = AESValidation(
            validation_id=f"AES-{investigation.id:04d}-{count:04d}",
            investigation_id=investigation.id,
            evidence_source_id=evidence.id,
            candidate_id=candidate_id,
            algorithm="AES",
            mode=str(validation.get("mode") or meta.get("mode") or "CBC"),
            key_length=int(validation.get("key_length") or meta.get("key_length") or 0),
            padding=str(validation.get("padding") or meta.get("padding") or "PKCS7"),
            iv_present=bool(validation.get("iv_present") or meta.get("iv_present")),
            known_plaintext=str(raw.get("plaintext") or raw.get("known_plaintext") or "")[:20000],
            known_ciphertext=str(raw.get("ciphertext") or raw.get("known_ciphertext") or "")[:40000],
            validation_result=str(validation.get("result") or "error"),
            confidence=1.0 if validation.get("valid") else 0.2,
            parameters=json_safe(validation),
            masked_key=str(validation.get("masked_key") or ""),
            key_fingerprint=fingerprint,
            notes="Validated against investigator-supplied laboratory reference data.",
        )
        db.add(record)
        created += 1
    db.flush()
    return created


def run_pipeline(
    db: Session,
    investigation: Investigation,
    evidence_sources: list[EvidenceSource],
    user: User,
    options: dict | None = None,
) -> dict:
    options = options or {}
    started = time.perf_counter()
    stages: list[dict] = []
    warnings: list[str] = []
    run = AnalysisRun(
        run_id=_run_id(investigation),
        investigation_id=investigation.id,
        status="running",
        triggered_by=user.username,
        input_evidence_ids=[item.evidence_id for item in evidence_sources],
    )
    db.add(run)
    investigation.status = "analysis_in_progress"
    db.commit()

    def stage(name: str, started_at: float, detail: dict | None = None) -> None:
        stages.append({
            "stage": name,
            "duration_ms": round((time.perf_counter() - started_at) * 1000, 1),
            "detail": detail or {},
        })

    try:
        # Stage 1 — input loading + validation
        t0 = time.perf_counter()
        documents: list[tuple[EvidenceSource, input_loader.LoadedDocument]] = []
        per_evidence_state: dict[int, dict] = {}
        evidence_by_public_id = {item.evidence_id: item for item in evidence_sources}
        for evidence in evidence_sources:
            state = {"documents": 0, "schemas": [], "artifacts": 0, "warnings": [], "error": ""}
            per_evidence_state[evidence.id] = state
            if evidence.hash_status == "mismatch" and not evidence.acknowledged_mismatch:
                state["error"] = "Analysis blocked: SHA-256 mismatch has not been acknowledged by an investigator."
                evidence.analysis_state = "blocked"
                evidence.analysis_message = state["error"]
                warnings.append(f"{evidence.evidence_id}: {state['error']}")
                continue
            suffix = Path(evidence.original_filename).suffix.lower()
            if suffix in UNSUPPORTED_SUFFIXES and not (
                evidence.source_category == "memory"
                and suffix in {".raw", ".mem", ".vmem", ".dmp"}
            ):
                state["error"] = (
                    f"Raw '{suffix}' evidence is not supported by this analysis path. "
                    "Windows memory images use offline Volatility 3; disk images require prepared "
                    "Autopsy/Sleuth Kit output imported as a separate evidence source."
                )
                evidence.analysis_state = "unsupported"
                evidence.analysis_message = state["error"]
                warnings.append(f"{evidence.evidence_id}: {state['error']}")
                continue
            try:
                path = _evidence_path(evidence)
                if not path.exists():
                    raise PipelineInputError("Stored evidence file is missing from the evidence vault")
                loaded = input_loader.load_documents(path, evidence.source_category)
                for document in loaded:
                    documents.append((evidence, document))
                    state["schemas"].append(document.schema)
                state["documents"] = len(loaded)
                if evidence.acknowledged_mismatch:
                    warnings.append(
                        f"{evidence.evidence_id}: integrity mismatch acknowledged; evidence treated as untrusted."
                    )
            except PipelineInputError as exc:
                state["error"] = str(exc)
                evidence.analysis_state = "failed"
                evidence.analysis_message = str(exc)
                warnings.append(f"{evidence.evidence_id}: {exc}")
            except Exception as exc:
                state["error"] = f"Unexpected input error: {type(exc).__name__}"
                evidence.analysis_state = "failed"
                evidence.analysis_message = state["error"]
                warnings.append(f"{evidence.evidence_id}: {state['error']}")
        stage("input_loader", t0, {"documents": len(documents)})

        if not documents:
            db.commit()
            raise PipelineError(
                "No analyzable documents were loaded. Check evidence formats and integrity status."
            )

        # Stage 2a — schema mapping (kept per document for correct provenance)
        t0 = time.perf_counter()
        mapped_documents: list[tuple[EvidenceSource, input_loader.LoadedDocument, list[dict]]] = []
        raw_count = 0
        for evidence, document in documents:
            try:
                mapped, map_warnings = schema_mapper.map_document(document, settings.default_timezone)
                mapped_documents.append((evidence, document, mapped))
                raw_count += len(mapped)
                per_evidence_state[evidence.id]["warnings"].extend(map_warnings)
                warnings.extend(f"{evidence.evidence_id}: {warning}" for warning in map_warnings)
            except Exception as exc:
                message = f"Schema mapping failed for {document.origin}: {type(exc).__name__}: {exc}"
                per_evidence_state[evidence.id]["error"] = message
                warnings.append(message)
        stage("schema_mapper", t0, {"raw_artifacts": raw_count})

        if not raw_count:
            db.commit()
            raise PipelineError("Schema mapping produced no artifacts from the selected evidence.")

        # Stage 2b — normalization
        t0 = time.perf_counter()
        normalized: list[dict] = []
        for evidence, document, mapped in mapped_documents:
            normalized.extend(
                normalizer.normalize_batch(
                    mapped,
                    case_id=investigation.case_id,
                    evidence_id=evidence.evidence_id,
                    default_timezone=document.document.get("timezone") or settings.default_timezone,
                )
            )
        _assign_artifact_ids(normalized, investigation)
        for evidence in evidence_sources:
            count = sum(1 for item in normalized if item.get("source_evidence_id") == evidence.evidence_id)
            per_evidence_state[evidence.id]["artifacts"] = count
        stage("normalizer", t0, {"artifacts": len(normalized)})

        # Stage 3 — extraction / enrichment
        t0 = time.perf_counter()
        normalized, extract_warnings = artifact_extractor.extract_artifacts(normalized)
        warnings.extend(extract_warnings)
        stage("artifact_extractor", t0, {"artifacts": len(normalized)})

        # Stage 4 — linking
        t0 = time.perf_counter()
        relationships, graph_stats, link_warnings = artifact_linker.link_artifacts(
            normalized,
            time_window_seconds=int(options.get("time_window_seconds") or 300),
            min_confidence=float(options.get("min_relationship_confidence") or 0.35),
        )
        warnings.extend(link_warnings)
        stage("artifact_linker", t0, {"relationships": len(relationships), **graph_stats})

        # Stage 5 — detection
        t0 = time.perf_counter()
        findings, detection_warnings = detection_engine.evaluate_detection(db, normalized, relationships)
        warnings.extend(detection_warnings)
        stage("detection_engine", t0, {"findings": len(findings)})

        # Stage 6 — threat scoring
        t0 = time.perf_counter()
        threat = threat_scoring.compute_threat_score(
            normalized, relationships, findings, evidence_sources
        )
        stage("threat_scoring", t0, {"score": threat["score"], "level": threat["level"]})

        # AES validation persistence
        aes_created = _persist_aes_validations(db, investigation, normalized, evidence_by_public_id)

        # Stage 7 — result builder / persistence
        t0 = time.perf_counter()
        result = result_builder.build_and_persist(
            db,
            investigation,
            evidence_sources,
            normalized,
            relationships,
            findings,
            threat,
            options=options,
            warnings=warnings,
            graph_stats=graph_stats,
        )
        stage("result_builder", t0, {"artifacts": len(normalized)})

        for evidence in evidence_sources:
            state = per_evidence_state.get(evidence.id, {})
            if evidence.analysis_state in ("blocked", "unsupported"):
                continue
            if state.get("error") and not state.get("documents"):
                evidence.analysis_state = "failed"
                evidence.analysis_message = state["error"]
                continue
            evidence.analysis_state = "parsed"
            evidence.status = "analyzed"
            evidence.analysis_message = (
                f"{state.get('artifacts', 0)} artifact(s) extracted from {state.get('documents', 0)} document(s)."
            )
            meta = dict(evidence.meta or {})
            meta["pipeline"] = {
                "parsed_at": utcnow().isoformat() + "Z",
                "documents": state.get("documents", 0),
                "schemas": sorted(set(state.get("schemas") or [])),
                "artifacts": state.get("artifacts", 0),
                "warnings": state.get("warnings", [])[:20],
            }
            evidence.meta = meta
        db.flush()

        run.status = "completed"
        run.finished_at = utcnow()
        run.stages = stages
        run.stats = {
            "documents": len(documents),
            "artifacts": len(normalized),
            "relationships": len(relationships),
            "findings": len(findings),
            "threat_score": threat["score"],
            "aes_validations_created": aes_created,
            "warnings": len(warnings),
        }
        run.error = ""
        db.commit()

        result["analysis_run"] = {
            "run_id": run.run_id,
            "status": run.status,
            "stages": stages,
            "stats": run.stats,
            "triggered_by": run.triggered_by,
            "started_at": run.started_at.isoformat() + "Z",
            "finished_at": run.finished_at.isoformat() + "Z",
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        }
        return result

    except Exception as exc:
        db.rollback()
        # Reload run/investigation after rollback
        run = db.scalar(select(AnalysisRun).where(AnalysisRun.run_id == run.run_id)) or run
        run.status = "failed"
        run.finished_at = utcnow()
        run.stages = stages
        run.error = f"{type(exc).__name__}: {exc}"
        investigation = db.get(Investigation, investigation.id)
        if investigation and investigation.status == "analysis_in_progress":
            investigation.status = "evidence_imported" if investigation.evidence_sources else "created"
        db.commit()
        if isinstance(exc, PipelineError):
            raise
        raise PipelineError(f"Pipeline failed: {type(exc).__name__}: {exc}") from exc
