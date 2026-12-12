"""Evidence import, integrity verification and chain-of-custody integration."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import EvidenceSource, Investigation, User
from ..models.evidence import SOURCE_CATEGORIES
from ..utils.files import safe_filename, sha256_file, write_upload_bounded
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc, parse_timestamp, utcnow
from . import audit_service, custody_service

settings = get_settings()


def next_evidence_id(db: Session, investigation: Investigation) -> str:
    count = db.query(EvidenceSource).filter(EvidenceSource.investigation_id == investigation.id).count()
    while True:
        candidate = f"EVD-{investigation.id:04d}-{count + 1:03d}"
        exists = db.scalar(select(EvidenceSource).where(EvidenceSource.evidence_id == candidate))
        if not exists:
            return candidate
        count += 1


def evidence_to_dict(evidence: EvidenceSource, include_custody: bool = False) -> dict:
    data = {
        "id": evidence.id,
        "evidence_id": evidence.evidence_id,
        "case_id": evidence.investigation.case_id if evidence.investigation else None,
        "original_filename": evidence.original_filename,
        "file_type": evidence.file_type,
        "source_category": evidence.source_category,
        "size_bytes": evidence.size_bytes,
        "sha256": evidence.sha256,
        "reference_sha256": evidence.reference_sha256,
        "hash_status": evidence.hash_status,
        "import_timestamp": iso_utc(evidence.import_timestamp),
        "acquisition_timestamp": iso_utc(evidence.acquisition_timestamp),
        "evidence_owner": evidence.evidence_owner,
        "description": evidence.description,
        "status": evidence.status,
        "analysis_state": evidence.analysis_state,
        "analysis_message": evidence.analysis_message,
        "analysis_blocked": evidence.analysis_blocked,
        "acknowledged_mismatch": evidence.acknowledged_mismatch,
        "meta": json_safe(evidence.meta) if evidence.meta else {},
    }
    if include_custody:
        data["custody"] = [custody_service.record_to_dict(record) for record in evidence.custody_records]
    return data


def _validate_category(category: str) -> str:
    category = (category or "generic_json").strip().lower()
    if category not in SOURCE_CATEGORIES:
        raise HTTPException(status_code=422, detail=f"source_category must be one of {SOURCE_CATEGORIES}")
    return category


def import_evidence(
    db: Session,
    investigation: Investigation,
    user: User,
    upload: UploadFile,
    *,
    source_category: str = "generic_json",
    description: str = "",
    evidence_owner: str = "",
    acquisition_timestamp: str | None = None,
    reference_sha256: str | None = None,
    synthetic: bool = False,
    request: Request | None = None,
) -> EvidenceSource:
    category = _validate_category(source_category)
    original = safe_filename(upload.filename or "evidence")
    suffix = Path(original).suffix.lower()
    if suffix not in settings.allowed_evidence_extensions:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported evidence extension '{suffix or 'none'}'. Allowed: {sorted(settings.allowed_evidence_extensions)}",
        )

    evidence_id = next_evidence_id(db, investigation)
    stored_name = f"{uuid.uuid4().hex}{suffix}"
    relative = f"{investigation.case_id}/{evidence_id}/{stored_name}"
    destination = settings.evidence_dir / relative
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        size, digest = write_upload_bounded(upload.file, destination, settings.max_upload_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc

    reference = (reference_sha256 or "").strip().lower() or None
    if reference and (len(reference) != 64 or any(c not in "0123456789abcdef" for c in reference)):
        destination.unlink(missing_ok=True)
        raise HTTPException(status_code=422, detail="reference_sha256 must be a 64-character hexadecimal digest")
    if reference:
        hash_status = "verified" if reference == digest else "mismatch"
    else:
        hash_status = "unverified"

    acquisition, _, _, _ = parse_timestamp(acquisition_timestamp) if acquisition_timestamp else (None, None, None, False)
    record = EvidenceSource(
        evidence_id=evidence_id,
        investigation_id=investigation.id,
        original_filename=original,
        stored_filename=stored_name,
        storage_path=relative,
        file_type=suffix.lstrip(".") or "unknown",
        source_category=category,
        size_bytes=size,
        sha256=digest,
        reference_sha256=reference,
        hash_status=hash_status,
        acquisition_timestamp=acquisition,
        evidence_owner=evidence_owner[:160],
        description=description[:5000],
        status="imported",
        analysis_state="pending",
        acknowledged_mismatch=False,
        meta={"synthetic": synthetic, "uploaded_by": user.username},
    )
    db.add(record)
    db.flush()

    custody_service.add_custody_record(
        db, investigation, user, "evidence_imported",
        f"Evidence {evidence_id} imported as {original} ({size} bytes).",
        evidence=record,
        payload={"filename": original, "size": size, "category": category, "synthetic": synthetic},
        commit=False,
    )
    custody_service.add_custody_record(
        db, investigation, user, "hash_calculated",
        f"SHA-256 calculated: {digest}",
        evidence=record,
        payload={"sha256": digest},
        commit=False,
    )
    custody_service.add_custody_record(
        db, investigation, user,
        "hash_verified" if hash_status == "verified" else ("hash_mismatch" if hash_status == "mismatch" else "hash_unverified"),
        {
            "verified": "Reference SHA-256 matches the imported file.",
            "mismatch": "Reference SHA-256 does NOT match the imported file; analysis is blocked until acknowledged.",
            "unverified": "No reference hash supplied; evidence remains unverified.",
        }[hash_status],
        evidence=record,
        payload={"sha256": digest, "reference_sha256": reference, "status": hash_status},
        commit=False,
    )
    if hash_status == "mismatch":
        record.status = "compromised"
        record.analysis_state = "blocked"
        record.analysis_message = "Hash mismatch; analysis blocked pending investigator acknowledgement."
    investigation.status = "evidence_imported" if investigation.status == "created" else investigation.status
    investigation.updated_at = utcnow()
    db.commit()

    audit_service.log_action(
        db, user, "evidence.import", "evidence", evidence_id,
        {"filename": original, "size": size, "hash_status": hash_status, "category": category},
        request=request,
    )
    db.refresh(record)
    return record


def verify_evidence(
    db: Session,
    evidence: EvidenceSource,
    user: User,
    reference_sha256: str | None = None,
    request: Request | None = None,
) -> dict:
    path = settings.evidence_dir / evidence.storage_path
    if not path.exists():
        raise HTTPException(status_code=410, detail="Stored evidence file is missing from the vault")
    recomputed = sha256_file(path)
    reference = (reference_sha256 or evidence.reference_sha256 or "").strip().lower() or None

    if recomputed != evidence.sha256:
        result = "vault_mismatch"
        evidence.hash_status = "mismatch"
        evidence.status = "compromised"
        evidence.analysis_state = "blocked"
        evidence.acknowledged_mismatch = False
        evidence.analysis_message = "Stored file hash no longer matches the import hash; evidence may have been altered."
    elif reference and recomputed != reference:
        result = "mismatch"
        evidence.hash_status = "mismatch"
        evidence.status = "compromised"
        evidence.analysis_state = "blocked"
        evidence.acknowledged_mismatch = False
        evidence.analysis_message = "Reference hash mismatch; analysis blocked pending acknowledgement."
    elif reference:
        result = "verified"
        evidence.hash_status = "verified"
        evidence.reference_sha256 = reference
        if evidence.status == "compromised":
            evidence.status = "imported"
        if evidence.analysis_state == "blocked" and evidence.acknowledged_mismatch:
            evidence.analysis_state = "pending"
    else:
        result = "unverified"
        evidence.hash_status = "unverified"
        evidence.status = "unverified"

    db.commit()
    custody_service.add_custody_record(
        db, evidence.investigation, user,
        "hash_verified" if result == "verified" else "hash_mismatch",
        f"Integrity verification result: {result}. Recomputed SHA-256: {recomputed}",
        evidence=evidence,
        payload={"result": result, "recomputed_sha256": recomputed, "reference_sha256": reference},
    )
    audit_service.log_action(
        db, user, "evidence.verify", "evidence", evidence.evidence_id,
        {"result": result, "recomputed_sha256": recomputed}, request=request,
    )
    return {
        "result": result,
        "recomputed_sha256": recomputed,
        "stored_sha256": evidence.sha256,
        "reference_sha256": reference,
        "hash_status": evidence.hash_status,
        "analysis_blocked": evidence.analysis_blocked,
    }


def acknowledge_mismatch(
    db: Session,
    evidence: EvidenceSource,
    user: User,
    note: str,
    request: Request | None = None,
) -> EvidenceSource:
    if evidence.hash_status != "mismatch":
        raise HTTPException(status_code=409, detail="Evidence does not have a hash mismatch to acknowledge")
    evidence.acknowledged_mismatch = True
    evidence.status = "unverified_acknowledged"
    evidence.analysis_state = "pending"
    evidence.analysis_message = "Hash mismatch acknowledged; analysis permitted with untrusted-evidence warning."
    meta = dict(evidence.meta or {})
    meta["mismatch_acknowledgement"] = {
        "by": user.username,
        "at": utcnow().isoformat() + "Z",
        "note": note[:2000],
    }
    evidence.meta = meta
    db.commit()
    custody_service.add_custody_record(
        db, evidence.investigation, user, "hash_mismatch_acknowledged",
        f"Investigator acknowledged hash mismatch: {note}",
        evidence=evidence,
        payload={"note": note},
    )
    audit_service.log_action(
        db, user, "evidence.acknowledge_mismatch", "evidence", evidence.evidence_id,
        {"note": note}, request=request,
    )
    return evidence


def preview_evidence(evidence: EvidenceSource, max_chars: int = 20000) -> dict:
    """Render a safe, read-only preview of text-like evidence.

    Binary images are never rendered or executed. Sensitive values are masked.
    """
    import csv
    import io
    import json
    import re

    from ..utils.jsonutil import mask_mapping

    suffix = Path(evidence.original_filename).suffix.lower()
    path = settings.evidence_dir / evidence.storage_path
    if not path.exists():
        raise HTTPException(status_code=410, detail="Stored evidence file is missing from the vault")
    if suffix not in (".json", ".csv", ".txt", ".log", ".conf", ".cfg", ".ini", ".xml", ".md"):
        return {
            "mode": "metadata",
            "preview": None,
            "truncated": False,
            "message": "Binary or raw evidence is not rendered in the browser. Download it or import prepared analysis output.",
        }
    raw = path.read_bytes()[: 512 * 1024]
    text = raw.decode("utf-8-sig", errors="replace")
    truncated = len(raw) >= 512 * 1024

    if suffix == ".json":
        try:
            parsed = json.loads(text)
            text = json.dumps(mask_mapping(parsed), indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            text = re.sub(
                r'(?i)("(?:password|secret|token|api[_-]?key|candidate[_-]?key)"\s*:\s*")[^"]*(")',
                r"\1********\2",
                text,
            )
    elif suffix == ".csv":
        try:
            reader = csv.reader(io.StringIO(text))
            rows = []
            for index, row in enumerate(reader):
                if index > 300:
                    truncated = True
                    break
                rows.append(row)
            if rows:
                header = [str(cell).lower() for cell in rows[0]]
                sensitive = [
                    idx for idx, name in enumerate(header)
                    if any(token in name for token in ("password", "secret", "token", "key", "credential"))
                ]
                for row in rows[1:]:
                    for idx in sensitive:
                        if idx < len(row):
                            row[idx] = "********"
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerows(rows)
            text = output.getvalue()
        except csv.Error:
            pass
    else:
        text = re.sub(
            r"(?i)((?:password|passwd|secret|token|api[_-]?key|candidate[_-]?key)\s*[:=]\s*)(\S+)",
            r"\1********",
            text,
        )

    if len(text) > max_chars:
        text = text[:max_chars]
        truncated = True
    return {"mode": "text", "preview": text, "truncated": truncated, "message": None}


def archive_evidence(
    db: Session,
    evidence: EvidenceSource,
    user: User,
    request: Request | None = None,
) -> EvidenceSource:
    evidence.status = "archived"
    db.commit()
    custody_service.add_custody_record(
        db, evidence.investigation, user, "evidence_archived",
        "Evidence marked as archived; original file retained in the vault.",
        evidence=evidence,
    )
    audit_service.log_action(db, user, "evidence.archive", "evidence", evidence.evidence_id, request=request)
    return evidence
