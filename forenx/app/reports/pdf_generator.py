"""Professional PDF forensic report generation with ReportLab."""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

ACCENT = colors.HexColor("#C8102E")
DARK = colors.HexColor("#12141A")
GREY = colors.HexColor("#5B6270")
LIGHT = colors.HexColor("#F2F3F5")
BORDER = colors.HexColor("#D5D8DE")

SEVERITY_COLORS = {
    "critical": colors.HexColor("#7F1D1D"),
    "high": colors.HexColor("#B91C1C"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#047857"),
    "informational": colors.HexColor("#475569"),
}


def _styles():
    base = getSampleStyleSheet()
    return {
        "cover_title": ParagraphStyle("CoverTitle", parent=base["Title"], fontName="Helvetica-Bold",
                                      fontSize=38, leading=44, textColor=ACCENT, alignment=TA_LEFT, spaceAfter=2),
        "cover_tag": ParagraphStyle("CoverTag", parent=base["Normal"], fontName="Helvetica-Oblique",
                                    fontSize=13, textColor=GREY, spaceAfter=20),
        "cover_h": ParagraphStyle("CoverH", parent=base["Heading1"], fontName="Helvetica-Bold",
                                  fontSize=19, leading=24, textColor=DARK, spaceBefore=8, spaceAfter=10),
        "h1": ParagraphStyle("H1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=15,
                             leading=19, textColor=ACCENT, spaceBefore=16, spaceAfter=8),
        "h2": ParagraphStyle("H2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11,
                             leading=14, textColor=DARK, spaceBefore=9, spaceAfter=4),
        "body": ParagraphStyle("Body", parent=base["BodyText"], fontName="Helvetica", fontSize=9,
                               leading=13, textColor=DARK, spaceAfter=6),
        "small": ParagraphStyle("Small", parent=base["BodyText"], fontName="Helvetica", fontSize=7.5,
                                leading=10, textColor=DARK),
        "cell": ParagraphStyle("Cell", parent=base["BodyText"], fontName="Helvetica", fontSize=7.2,
                               leading=9.4, textColor=DARK),
        "header": ParagraphStyle("Header", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=7.2,
                                 leading=9.4, textColor=colors.white),
        "mono": ParagraphStyle("Mono", parent=base["BodyText"], fontName="Courier", fontSize=7,
                               leading=9, textColor=DARK),
        "quote": ParagraphStyle("Quote", parent=base["BodyText"], fontName="Helvetica-Oblique", fontSize=8.5,
                                leading=12, textColor=GREY, leftIndent=8, borderPadding=6,
                                backColor=LIGHT, spaceBefore=4, spaceAfter=8),
    }


class _NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        self._case_label = kwargs.pop("case_label", "ForenX")
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total: int) -> None:
        width, _ = A4
        self.saveState()
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.4)
        self.line(18 * mm, 15 * mm, width - 18 * mm, 15 * mm)
        self.setFont("Helvetica", 7)
        self.setFillColor(GREY)
        self.drawString(18 * mm, 10 * mm, f"ForenX · {self._case_label} · Confidential forensic report")
        self.drawRightString(width - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {total}")
        self.restoreState()


def _p(value, style):
    return Paragraph(escape(str(value if value is not None else "—")), style)


def _table(headers, rows, widths, styles, header_bg=DARK, font_size=None):
    data = [[Paragraph(f"<b>{escape(str(header))}</b>", styles["header"]) for header in headers]]
    for row in rows:
        data.append([_p(cell, styles["cell"]) for cell in row])
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    commands = [
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for index in range(1, len(data)):
        if index % 2 == 0:
            commands.append(("BACKGROUND", (0, index), (-1, index), LIGHT))
    table.setStyle(TableStyle(commands))
    return table


def _section(number: int, title: str, styles) -> Paragraph:
    return Paragraph(f"{number}. {escape(title)}", styles["h1"])


def _kv_table(rows, styles, widths=(42 * mm, 128 * mm)):
    return _table(["Field", "Value"], rows, widths, styles)


def _severity_cell(value: str) -> str:
    return str(value or "informational").upper()


def build_pdf(
    path: Path,
    result: dict,
    custody: list[dict],
    *,
    generated_by: str = "ForenX",
    options: dict | None = None,
    run: dict | None = None,
) -> Path:
    options = options or {}
    styles = _styles()
    path.parent.mkdir(parents=True, exist_ok=True)
    investigation = result.get("investigation") or {}
    summary = result.get("summary") or {}
    threat = result.get("threat_score") or {}
    case_label = investigation.get("case_id") or "CASE"

    doc = SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=20 * mm,
        title=f"ForenX Forensic Report — {case_label}",
        author=generated_by,
        subject="Digital Forensics & Incident Investigation Report",
        creator="ForenX",
    )
    story = []
    synthetic = any(item.get("synthetic") for item in result.get("evidence_integrity") or [])

    # ---------------------------------------------------------------- cover
    story.append(Spacer(1, 26 * mm))
    story.append(Paragraph("ForenX", styles["cover_title"]))
    story.append(Paragraph("Every trace tells a story.", styles["cover_tag"]))
    story.append(Table([[""]], colWidths=[174 * mm], rowHeights=[1.6],
                       style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), ACCENT)])))
    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph("Digital Forensics &amp; Incident Investigation Report", styles["cover_h"]))
    story.append(Spacer(1, 3 * mm))
    cover_rows = [
        ["Case ID", case_label],
        ["Case name", investigation.get("name")],
        ["Investigator", investigation.get("investigator") or generated_by],
        ["Incident type", investigation.get("incident_type")],
        ["Incident date", investigation.get("incident_date") or "Not recorded"],
        ["Report generated", result.get("generated_at") or "—"],
        ["Case status", investigation.get("status")],
        ["Threat score", f"{threat.get('score', 0)} / 100 ({str(threat.get('level', 'informational')).upper()})"],
        ["Evidence sources", summary.get("evidence_count", 0)],
        ["Classification", "CONFIDENTIAL — ACADEMIC LABORATORY USE"],
    ]
    story.append(_kv_table(cover_rows, styles, widths=(40 * mm, 130 * mm)))
    story.append(Spacer(1, 8 * mm))
    if synthetic:
        story.append(Paragraph(
            "<b>SYNTHETIC DATASET NOTICE.</b> This report includes evidence explicitly labelled as synthetic "
            "laboratory data. It must not be represented as a real incident or real forensic evidence.",
            styles["quote"],
        ))
    story.append(Paragraph(
        "This report is an investigative aid. Detection findings and threat scores are not proof of compromise. "
        "All cryptographic validation was performed against artificial laboratory reference data only.",
        styles["quote"],
    ))
    story.append(PageBreak())

    # ------------------------------------------------------- 1. context
    story.append(_section(1, "Investigation Context", styles))
    story.append(_p(investigation.get("description") or "No case description was recorded.", styles["body"]))
    story.append(_kv_table([
        ["Case ID", case_label],
        ["Incident type", investigation.get("incident_type")],
        ["Investigator", investigation.get("investigator")],
        ["Opened", investigation.get("incident_date") or "—"],
        ["Status", investigation.get("status")],
        ["Severity", investigation.get("severity")],
    ], styles))
    if investigation.get("notes"):
        story.append(Paragraph("Case notes", styles["h2"]))
        story.append(_p(investigation["notes"], styles["body"]))

    # ------------------------------------------------------- 2. objectives
    story.append(_section(2, "Objectives", styles))
    objectives = [
        "Preserve evidence integrity and document chain-of-custody for every imported source.",
        "Normalize multi-source forensic artifacts into a common, provenance-preserving schema.",
        "Correlate artifacts across disk, memory, browser, Wi-Fi, router, firewall and AES laboratory evidence.",
        "Identify and explain suspicious activity without overstating the available evidence.",
        "Produce an explainable threat assessment, timeline, correlation matrix and hypotheses.",
        "Document limitations and recommended next steps for the investigation.",
    ]
    for objective in objectives:
        story.append(Paragraph(f"• {escape(objective)}", styles["body"]))

    # ------------------------------------------------------- 3. evidence
    story.append(_section(3, "Evidence Inventory", styles))
    evidence_rows = []
    for item in result.get("evidence_integrity") or []:
        evidence_rows.append([
            item.get("evidence_id"), item.get("filename"), item.get("source_category"),
            item.get("hash_status"), item.get("analysis_state"),
            "YES" if item.get("synthetic") else "no",
        ])
    if evidence_rows:
        story.append(_table(
            ["ID", "File", "Category", "Hash status", "Analysis", "Synthetic"],
            evidence_rows, [24 * mm, 58 * mm, 22 * mm, 24 * mm, 24 * mm, 18 * mm], styles,
        ))
    else:
        story.append(_p("No evidence was imported.", styles["body"]))

    # ------------------------------------------------------- 4. custody
    story.append(_section(4, "Chain of Custody", styles))
    custody_rows = [
        [str(record.get("seq")), record.get("timestamp"), record.get("actor"),
         record.get("action"), record.get("evidence_id") or "—", (record.get("record_hash") or "")[:16] + "…"]
        for record in custody[:200]
    ]
    if custody_rows:
        story.append(_table(
            ["#", "Timestamp", "Actor", "Action", "Evidence", "Hash"],
            custody_rows, [9 * mm, 33 * mm, 25 * mm, 34 * mm, 28 * mm, 26 * mm], styles,
        ))
        story.append(Paragraph(
            f"{len(custody)} custody record(s). Each record hash covers the previous hash and the record payload. "
            "Tampering invalidates the chain and is reported by the verification endpoint.",
            styles["small"],
        ))
    else:
        story.append(_p("No custody records are available.", styles["body"]))

    # ------------------------------------------------------- 5. integrity
    story.append(_section(5, "Integrity Verification", styles))
    integrity_rows = [
        [item.get("evidence_id"), (item.get("sha256") or "")[:32] + "…",
         (item.get("reference_sha256") or "not supplied")[:32] + ("…" if item.get("reference_sha256") else ""),
         item.get("hash_status")]
        for item in result.get("evidence_integrity") or []
    ]
    if integrity_rows:
        story.append(_table(
            ["Evidence", "SHA-256 (truncated)", "Reference", "Status"],
            integrity_rows, [26 * mm, 52 * mm, 52 * mm, 26 * mm], styles,
        ))
        story.append(_p(
            "Full SHA-256 digests are recorded in the JSON export and in the evidence vault metadata. "
            "Original files are never modified by ForenX.",
            styles["small"],
        ))

    # ------------------------------------------------------- 6. methodology
    story.append(_section(6, "Methodology", styles))
    stages = [
        ("Input JSON/CSV", "Pydantic validation of imported laboratory evidence; malformed input is rejected."),
        ("Schema mapping", "Adapters for canonical ForenX, Volatility 3, Autopsy/Sleuth Kit, browser, Wi-Fi, router, firewall and AES formats."),
        ("Normalization", "UTC timestamp normalization, path/IP/domain/process normalization with original values preserved."),
        ("Artifact extraction", "Modular analyzers enrich artifacts and record suspicion reasons without asserting maliciousness."),
        ("Artifact linking", "NetworkX graph built from PID/PPID, file paths, hashes, domains, downloads, Wi-Fi and router evidence."),
        ("Detection", "Configurable rule engine with explanations, confidence and recommended investigation steps."),
        ("Threat scoring", "Explainable weighted score with positive/negative evidence, limitations and uncertainty penalty."),
        ("Result builder", "Persists artifacts, relationships, findings, timeline, matrix and AES validation results."),
    ]
    story.append(_table(["Stage", "Description"], [[name, text] for name, text in stages],
                        [38 * mm, 136 * mm], styles))

    # ------------------------------------------------------- 7. tools
    story.append(_section(7, "Tools and Versions", styles))
    story.append(_table(
        ["Component", "Version / role"],
        [
            ["ForenX", "1.0.0"],
            ["Python", "3.12+ (runtime: 3.15 in this laboratory)"],
            ["FastAPI / SQLAlchemy / Pydantic", "REST API, ORM, schema validation"],
            ["NetworkX", "Artifact relationship graph"],
            ["cryptography", "Controlled AES-128/192/256 validation against laboratory references"],
            ["ReportLab", "PDF report rendering"],
            ["Autopsy / The Sleuth Kit", "Prepared-output import adapter; disk images are analyzed externally"],
            ["Volatility 3", "Optional offline Windows memory analysis using pslist/netscan"],
        ],
        [52 * mm, 122 * mm], styles,
    ))

    # ------------------------------------------------------- 8. observations
    story.append(_section(8, "Observations", styles))
    story.append(_p(
        f"{summary.get('artifact_count', 0)} artifacts were extracted from {summary.get('evidence_count', 0)} evidence source(s). "
        f"{summary.get('relationship_count', 0)} evidence-supported relationships and {summary.get('finding_count', 0)} detection findings were recorded. "
        f"The explainable threat score is {threat.get('score', 0)}/100 ({str(threat.get('level', 'informational')).upper()}).",
        styles["body"],
    ))
    findings = result.get("findings") or []
    observation_rows = [
        [finding.get("rule_key"), finding.get("rule_name"), _severity_cell(finding.get("severity")),
         f"{float(finding.get('confidence') or 0):.2f}", (finding.get("explanation") or "")[:260]]
        for finding in findings[:30]
    ]
    if observation_rows:
        story.append(_table(
            ["Rule", "Finding", "Severity", "Conf.", "Summary"],
            observation_rows, [17 * mm, 38 * mm, 18 * mm, 11 * mm, 90 * mm], styles,
        ))

    # ------------------------------------------------------- 9. artifacts
    story.append(_section(9, "Artifact Analysis", styles))
    by_type = summary.get("artifacts_by_type") or {}
    if by_type:
        story.append(_table(["Artifact type", "Count"], sorted(by_type.items()), [60 * mm, 30 * mm], styles))
    suspicious = [item for item in result.get("artifacts") or [] if item.get("is_suspicious")][:40]
    if suspicious:
        story.append(Paragraph("Suspicious artifacts (indicators, not conclusions)", styles["h2"]))
        story.append(_table(
            ["Time (UTC)", "Type", "Process / file", "Indicators"],
            [[
                item.get("timestamp") or "—", item.get("artifact_type"),
                item.get("process_name") or item.get("file_path") or item.get("ip_address") or "—",
                "; ".join((item.get("suspicion_reasons") or [])[:3]),
            ] for item in suspicious],
            [30 * mm, 22 * mm, 55 * mm, 67 * mm], styles,
        ))

    # ------------------------------------------------------- 10. timeline
    story.append(_section(10, "Timeline", styles))
    timeline = result.get("timeline") or []
    selected = [event for event in timeline if event.get("selected_for_report")]
    use_events = timeline if options.get("include_full_timeline") else (selected or timeline)
    use_events = use_events[:300]
    if use_events:
        story.append(_table(
            ["Time (UTC)", "Source", "Severity", "Event", "Conf."],
            [[event.get("event_time") or "—", event.get("source_category"),
              _severity_cell(event.get("severity")), event.get("title"),
              f"{float(event.get('confidence') or 0):.2f}"] for event in use_events],
            [30 * mm, 20 * mm, 18 * mm, 94 * mm, 12 * mm], styles,
        ))
        story.append(Paragraph(
            f"{len(use_events)} event(s) shown. Selected report events: {len(selected)}. "
            "Normalized timestamps are UTC; original timestamps and timezones are retained in the JSON result.",
            styles["small"],
        ))
    else:
        story.append(_p("No timestamped timeline events are available.", styles["body"]))

    # ------------------------------------------------------- 11. matrix
    story.append(_section(11, "Correlation Matrix", styles))
    matrix = result.get("correlation_matrix") or []
    matrix_rows = [
        [row.get("timestamp") or "—", row.get("event"), row.get("process") or "—",
         row.get("detection") or "—", f"{float(row.get('confidence') or 0):.2f}"]
        for row in matrix[:60]
    ]
    if matrix_rows:
        story.append(_table(
            ["Time (UTC)", "Event", "Process", "Detection", "Conf."],
            matrix_rows, [30 * mm, 66 * mm, 34 * mm, 32 * mm, 12 * mm], styles,
        ))
        story.append(_p(f"Showing {len(matrix_rows)} of {len(matrix)} matrix rows. Full matrix is available in the JSON/CSV export.", styles["small"]))
    else:
        story.append(_p("No correlation matrix rows are available.", styles["body"]))

    # ------------------------------------------------------- 12. AES
    story.append(_section(12, "AES Laboratory Validation", styles))
    aes = result.get("aes_validations") or []
    if aes:
        story.append(_table(
            ["Candidate", "Key", "Mode", "Result", "Masked key", "Fingerprint"],
            [[item.get("candidate_id"), f"{item.get('key_length')}-bit", item.get("mode"),
              item.get("validation_result"), item.get("masked_key"), item.get("key_fingerprint")]
             for item in aes],
            [22 * mm, 16 * mm, 15 * mm, 18 * mm, 58 * mm, 35 * mm], styles,
        ))
        story.append(Paragraph(
            "Candidate keys are masked in all interfaces and reports. Validation succeeds only when the cryptographic "
            "operation reproduces the supplied laboratory plaintext/ciphertext exactly.",
            styles["small"],
        ))
    else:
        story.append(_p("No AES laboratory validation was recorded.", styles["body"]))

    # ------------------------------------------------------- 13. findings
    story.append(_section(13, "Detection Findings", styles))
    if findings:
        for finding in findings:
            block = [
                Paragraph(
                    f"{escape(finding.get('rule_key', ''))} — {escape(finding.get('rule_name', ''))} "
                    f"<font color='#{SEVERITY_COLORS.get(finding.get('severity'), GREY).hexval()[2:]}'>"
                    f"[{_severity_cell(finding.get('severity'))}]</font>",
                    styles["h2"],
                ),
                _p(f"Confidence: {float(finding.get('confidence') or 0):.2f} · Status: {finding.get('status')}", styles["small"]),
                _p(finding.get("explanation"), styles["body"]),
                _p(f"Recommended steps: {finding.get('recommendation')}", styles["small"]),
                Spacer(1, 4),
            ]
            story.append(KeepTogether(block))
    else:
        story.append(_p("No detection findings were produced.", styles["body"]))

    # ------------------------------------------------------- 14. hypotheses
    story.append(_section(14, "Hypotheses", styles))
    hypotheses = result.get("hypotheses") or []
    if hypotheses:
        story.append(_table(
            ["ID", "Hypothesis", "Status", "Conf.", "Notes"],
            [[item.get("hypothesis_id"), item.get("description"), item.get("status"),
              f"{float(item.get('confidence') or 0):.2f}", item.get("notes")] for item in hypotheses],
            [22 * mm, 78 * mm, 20 * mm, 12 * mm, 42 * mm], styles,
        ))
        story.append(Paragraph(
            "Competing hypotheses are maintained deliberately. The platform does not select a preferred hypothesis.",
            styles["small"],
        ))
    else:
        story.append(_p("No hypotheses were recorded. Investigators should document at least two competing explanations where feasible.", styles["body"]))

    # ------------------------------------------------------- 15. threat
    story.append(_section(15, "Threat Assessment", styles))
    story.append(Paragraph(
        f"<b>Score: {threat.get('score', 0)} / 100 — {_severity_cell(threat.get('level'))}</b> "
        f"(confidence {float(threat.get('confidence') or 0):.2f})",
        styles["body"],
    ))
    factor_rows = [
        [factor.get("label"), f"{float(factor.get('weight') or 0):.2f}",
         f"{float(factor.get('raw') or 0):.3f}", f"{float(factor.get('contribution') or 0):+.2f}",
         factor.get("explanation")]
        for factor in threat.get("factors") or []
    ]
    if factor_rows:
        story.append(_table(
            ["Factor", "Weight", "Raw", "Points", "Explanation"],
            factor_rows, [40 * mm, 13 * mm, 13 * mm, 15 * mm, 93 * mm], styles,
        ))
    if threat.get("positive_evidence"):
        story.append(Paragraph("Positive evidence", styles["h2"]))
        for item in threat["positive_evidence"]:
            story.append(Paragraph(f"• {escape(item.get('text', ''))}", styles["small"]))
    if threat.get("negative_evidence"):
        story.append(Paragraph("Negative / contradictory evidence", styles["h2"]))
        for item in threat["negative_evidence"]:
            story.append(Paragraph(f"• {escape(item.get('text', ''))}", styles["small"]))

    # ------------------------------------------------------- 16. conclusion
    story.append(_section(16, "Conclusion", styles))
    conclusion = options.get("conclusion") or investigation.get("conclusion")
    story.append(_p(conclusion or (
        "No final conclusion has been recorded. The findings and threat score are investigative aids; "
        "the investigator must corroborate them with independent evidence before concluding."
    ), styles["body"]))

    # ------------------------------------------------------- 17. limitations
    story.append(_section(17, "Limitations", styles))
    limitations = result.get("limitations") or []
    if not limitations:
        limitations = ["No limitations were recorded; this is unusual and should be reviewed."]
    for limitation in limitations:
        story.append(Paragraph(f"• {escape(str(limitation))}", styles["small"]))

    # ------------------------------------------------------- 18. recommendations
    story.append(_section(18, "Recommendations", styles))
    recommendations = result.get("recommendations") or []
    if options.get("recommendations"):
        recommendations = recommendations + [{"source": "investigator", "text": options["recommendations"]}]
    if recommendations:
        for item in recommendations:
            story.append(Paragraph(
                f"• {escape(str(item.get('text', '')))} <font color='#5B6270'>({escape(str(item.get('source', '')))})</font>",
                styles["small"],
            ))
    else:
        story.append(_p("No recommendations were recorded.", styles["body"]))

    # ------------------------------------------------------- 19. annexes
    story.append(_section(19, "Technical Annexes", styles))
    story.append(Paragraph("A. Full evidence hashes", styles["h2"]))
    for item in result.get("evidence_integrity") or []:
        story.append(Paragraph(
            f"<b>{escape(item.get('evidence_id'))}</b> — {escape(item.get('filename'))}<br/>"
            f"SHA-256: <font name='Courier' size='7'>{escape(item.get('sha256') or '')}</font><br/>"
            f"Reference: <font name='Courier' size='7'>{escape(item.get('reference_sha256') or 'not supplied')}</font>",
            styles["small"],
        ))
        story.append(Spacer(1, 3))
    story.append(Paragraph("B. Chain-of-custody head", styles["h2"]))
    if custody:
        story.append(Paragraph(
            f"Records: {len(custody)} · Head hash: <font name='Courier' size='7'>{escape(custody[-1].get('record_hash') or '')}</font>",
            styles["small"],
        ))
    story.append(Paragraph("C. Pipeline execution", styles["h2"]))
    if run:
        story.append(_p(
            f"Run {run.get('run_id')} · status {run.get('status')} · triggered by {run.get('triggered_by')} · "
            f"duration {run.get('duration_ms')} ms",
            styles["small"],
        ))
        for stage in run.get("stages") or []:
            story.append(Paragraph(
                f"• {escape(str(stage.get('stage')))} — {stage.get('duration_ms')} ms",
                styles["small"],
            ))
    else:
        story.append(_p("No analysis run metadata is available.", styles["small"]))
    story.append(Paragraph("D. Scoring weights", styles["h2"]))
    for key, value in (threat.get("weights") or {}).items():
        story.append(Paragraph(f"• {escape(str(key))}: {value}", styles["small"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "End of report. ForenX — Every trace tells a story. "
        "Generated for academic laboratory use. Findings require independent corroboration.",
        styles["quote"],
    ))

    doc.build(story, canvasmaker=lambda *args, **kwargs: _NumberedCanvas(*args, case_label=case_label, **kwargs))
    return path
