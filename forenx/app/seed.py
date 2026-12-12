"""Database seeding helpers.

Run ``python -m forenx.app.seed`` to create the three laboratory accounts,
seed the built-in detection rules and (optionally) import the synthetic dataset
into a demonstration case.

Demo passwords are read from environment variables when provided; otherwise
the documented laboratory defaults are used. They must be changed before any
real deployment.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile

from .config import get_settings
from .database import SessionLocal, init_db
from .models import DetectionRule, Hypothesis, Investigation, User
from .pipeline.detection_rules import BUILTIN_RULES
from .security.passwords import hash_password
from .services import custody_service, evidence_service
from .synthetic import generate

settings = get_settings()

DEFAULT_ACCOUNTS = [
    {
        "username": "admin",
        "full_name": "Laboratory Administrator",
        "email": "admin@forenx.test",
        "role": "admin",
        "password": os.getenv("FORENX_ADMIN_PASSWORD", "ForenX-Admin-2026"),
    },
    {
        "username": "investigator",
        "full_name": "Amina Investigator",
        "email": "investigator@forenx.test",
        "role": "investigator",
        "password": os.getenv("FORENX_INVESTIGATOR_PASSWORD", "ForenX-Investigator-2026"),
    },
    {
        "username": "reviewer",
        "full_name": "Youssef Reviewer",
        "email": "reviewer@forenx.test",
        "role": "reviewer",
        "password": os.getenv("FORENX_REVIEWER_PASSWORD", "ForenX-Reviewer-2026"),
    },
]


def seed_detection_rules(db: Session) -> int:
    created = 0
    for definition in BUILTIN_RULES:
        existing = db.scalar(
            select(DetectionRule).where(DetectionRule.rule_key == definition["rule_key"])
        )
        if existing:
            continue
        db.add(DetectionRule(
            rule_key=definition["rule_key"],
            name=definition["name"],
            description=definition.get("description", ""),
            category=definition.get("category", "general"),
            severity=definition.get("severity", "medium"),
            conditions=definition.get("conditions") or {},
            required_artifacts=definition.get("required_artifacts") or [],
            confidence=float(definition.get("confidence", 0.5)),
            explanation=definition.get("explanation", ""),
            recommendation=definition.get("recommendation", ""),
            enabled=True,
            builtin=True,
            version="1.0",
        ))
        created += 1
    db.commit()
    return created


def seed_users(db: Session) -> list[User]:
    users: list[User] = []
    for account in DEFAULT_ACCOUNTS:
        existing = db.scalar(select(User).where(User.username == account["username"]))
        if existing:
            users.append(existing)
            continue
        user = User(
            username=account["username"],
            full_name=account["full_name"],
            email=account["email"],
            password_hash=hash_password(account["password"]),
            role=account["role"],
            is_active=True,
        )
        db.add(user)
        db.flush()
        users.append(user)
    db.commit()
    return users


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def seed_demo_case(db: Session, investigator: User | None = None) -> Investigation | None:
    investigator = investigator or db.scalar(select(User).where(User.username == "investigator"))
    if not investigator:
        return None
    existing = db.scalar(
        select(Investigation).where(Investigation.name == "Synthetic multi-source laboratory incident")
    )
    if existing:
        return existing

    case_id = "CASE-2026-0001"
    if db.scalar(select(Investigation).where(Investigation.case_id == case_id)):
        case_id = f"CASE-2026-{db.query(Investigation).count() + 1:04d}"

    investigation = Investigation(
        case_id=case_id,
        name="Synthetic multi-source laboratory incident",
        description=(
            "Demonstration case built exclusively from the ForenX synthetic dataset. "
            "It exercises disk, memory, browser, Wi-Fi, router, firewall and AES adapters. "
            "No real system, person or credential is represented."
        ),
        investigator_id=investigator.id,
        incident_type="synthetic-multi-source",
        severity="high",
        status="evidence_imported",
        notes=(
            "This case is generated for academic demonstration. Findings are investigative "
            "aids and must not be represented as a real incident."
        ),
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    custody_service.add_custody_record(
        db, investigation, investigator, "case_created",
        "Synthetic demonstration case created by the seed script.",
        payload={"synthetic": True, "case_id": investigation.case_id},
    )

    files = generate(settings.synthetic_dir)
    categories = {
        "memory_volatility3.json": "memory",
        "disk_autopsy.json": "disk",
        "browser_history.json": "browser",
        "wifi_events.json": "wifi",
        "router_config_diff.json": "router",
        "firewall_logs.json": "firewall",
        "aes_lab_reference.json": "aes",
    }
    for path in files:
        category = categories.get(path.name)
        if not category:
            continue
        with open(path, "rb") as handle:
            upload = UploadFile(file=handle, filename=path.name)
            evidence_service.import_evidence(
                db,
                investigation,
                investigator,
                upload,
                source_category=category,
                description=f"Synthetic laboratory dataset: {path.name}",
                evidence_owner=investigator.full_name or investigator.username,
                reference_sha256=_sha256(path),
                synthetic=True,
            )

    hypotheses = [
        (
            "The invoice document used a malicious macro to launch an encoded PowerShell "
            "command, which downloaded and executed a remote-access payload.",
            "proposed",
            0.45,
        ),
        (
            "The activity was an authorised laboratory exercise or software update test, "
            "and the suspicious artifacts are deliberate training material.",
            "proposed",
            0.35,
        ),
    ]
    for index, (description, status, confidence) in enumerate(hypotheses, start=1):
        db.add(Hypothesis(
            hypothesis_id=f"HYP-{investigation.id:04d}-{index:02d}",
            investigation_id=investigation.id,
            description=description,
            status=status,
            confidence=confidence,
            notes="Competing hypothesis recorded by the seed script; neither is preferred.",
        ))
    db.commit()
    db.refresh(investigation)
    return investigation


def seed_all(include_demo: bool = True) -> dict:
    init_db()
    with SessionLocal() as db:
        rules = seed_detection_rules(db)
        users = seed_users(db)
        investigation = seed_demo_case(db) if include_demo else None
        return {
            "rules_created": rules,
            "users": [user.username for user in users],
            "demo_case": investigation.case_id if investigation else None,
        }


if __name__ == "__main__":  # pragma: no cover
    include_demo = os.getenv("FORENX_SEED_DEMO", "1") != "0"
    print(seed_all(include_demo=include_demo))
