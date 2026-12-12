"""Tamper-evident chain of custody.

Each record hash covers the previous hash plus the canonical record payload.
Altering any field, reordering records or breaking the linkage invalidates the
chain and is reported by the verification endpoint.
"""

from __future__ import annotations

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import ChainOfCustody, EvidenceSource, Investigation, User
from ..utils.files import compute_chain_hash
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc, utcnow


def _canonical_payload(record: ChainOfCustody, evidence_public_id: str | None, extra: dict) -> dict:
    return {
        "seq": record.seq,
        "timestamp": iso_utc(record.timestamp),
        "actor": record.actor_label,
        "action": record.action,
        "evidence_id": evidence_public_id,
        "description": record.description,
        "extra": extra,
    }


def add_custody_record(
    db: Session,
    investigation: Investigation,
    user: User | None,
    action: str,
    description: str = "",
    evidence: EvidenceSource | None = None,
    payload: dict | None = None,
    commit: bool = True,
) -> ChainOfCustody:
    last = db.scalar(
        select(ChainOfCustody)
        .where(ChainOfCustody.investigation_id == investigation.id)
        .order_by(ChainOfCustody.seq.desc())
    )
    seq = (last.seq + 1) if last else 1
    prev_hash = last.record_hash if last else ""
    record = ChainOfCustody(
        investigation_id=investigation.id,
        evidence_source_id=evidence.id if evidence else None,
        seq=seq,
        timestamp=utcnow(),
        user_id=user.id if user else None,
        actor_label=user.username if user else "system",
        action=action,
        description=description[:5000],
        prev_hash=prev_hash,
        record_hash="",
        payload=json_safe(payload or {}),
    )
    canonical = _canonical_payload(record, evidence.evidence_id if evidence else None, record.payload)
    record.record_hash = compute_chain_hash(prev_hash, canonical)
    db.add(record)
    if commit:
        db.commit()
    else:
        db.flush()
    return record


def verify_chain(db: Session, investigation: Investigation) -> dict:
    records = db.scalars(
        select(ChainOfCustody)
        .where(ChainOfCustody.investigation_id == investigation.id)
        .order_by(ChainOfCustody.seq.asc())
    ).all()
    previous_hash = ""
    issues: list[dict] = []
    for expected_seq, record in enumerate(records, start=1):
        if record.seq != expected_seq:
            issues.append({
                "seq": record.seq,
                "issue": f"Sequence gap: expected {expected_seq}",
                "record_id": record.id,
            })
        evidence_public_id = record.evidence_source.evidence_id if record.evidence_source else None
        canonical = _canonical_payload(record, evidence_public_id, record.payload or {})
        expected_hash = compute_chain_hash(previous_hash, canonical)
        if record.prev_hash != previous_hash:
            issues.append({
                "seq": record.seq,
                "issue": "Previous hash linkage mismatch",
                "record_id": record.id,
            })
        if record.record_hash != expected_hash:
            issues.append({
                "seq": record.seq,
                "issue": "Record hash does not match its contents",
                "record_id": record.id,
            })
        previous_hash = record.record_hash
    return {
        "valid": not issues,
        "record_count": len(records),
        "issues": issues,
        "head_hash": previous_hash,
    }


def record_to_dict(record: ChainOfCustody) -> dict:
    return {
        "id": record.id,
        "seq": record.seq,
        "timestamp": iso_utc(record.timestamp),
        "actor": record.actor_label,
        "user_id": record.user_id,
        "action": record.action,
        "evidence_id": record.evidence_source.evidence_id if record.evidence_source else None,
        "description": record.description,
        "prev_hash": record.prev_hash,
        "record_hash": record.record_hash,
        "payload": json_safe(record.payload) if record.payload else {},
    }


def export_records(db: Session, investigation: Investigation) -> list[dict]:
    records = db.scalars(
        select(ChainOfCustody)
        .where(ChainOfCustody.investigation_id == investigation.id)
        .order_by(ChainOfCustody.seq.asc())
    ).all()
    return [record_to_dict(record) for record in records]
