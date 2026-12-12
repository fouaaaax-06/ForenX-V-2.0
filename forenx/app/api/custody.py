"""Chain-of-custody API and exports."""

from __future__ import annotations

import csv
import io
import json

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Investigation, User
from ..security.deps import get_current_user, get_investigation_for_user
from ..services import custody_service
from .common import ok

router = APIRouter(prefix="/api/investigations", tags=["Chain of Custody"])


@router.get("/{case_id}/custody")
def list_custody(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    return ok(custody_service.export_records(db, investigation))


@router.get("/{case_id}/custody/verify")
def verify_custody(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    return ok(custody_service.verify_chain(db, investigation))


@router.get("/{case_id}/custody/export")
def export_custody(
    format: str = Query("json", pattern="^(json|csv)$"),
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    records = custody_service.export_records(db, investigation)
    if format == "json":
        body = json.dumps(
            {"case_id": investigation.case_id, "chain": records,
             "verification": custody_service.verify_chain(db, investigation)},
            indent=2, ensure_ascii=False,
        )
        return Response(
            body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{investigation.case_id}_custody.json"'},
        )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["seq", "timestamp", "actor", "action", "evidence_id", "description",
                     "prev_hash", "record_hash"])
    for record in records:
        writer.writerow([
            record["seq"], record["timestamp"], record["actor"], record["action"],
            record["evidence_id"] or "", record["description"], record["prev_hash"], record["record_hash"],
        ])
    return Response(
        output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{investigation.case_id}_custody.csv"'},
    )
