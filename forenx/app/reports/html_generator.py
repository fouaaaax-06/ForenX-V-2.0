"""HTML report generation using Jinja2."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..config import get_settings

settings = get_settings()


def build_html(
    path: Path,
    result: dict,
    custody: list[dict],
    *,
    generated_by: str = "ForenX",
    options: dict | None = None,
    run: dict | None = None,
) -> Path:
    environment = Environment(
        loader=FileSystemLoader(str(settings.templates_dir / "reports")),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template("forensic_report.html")
    html = template.render(
        result=result,
        custody=custody,
        generated_by=generated_by,
        options=options or {},
        run=run or {},
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path
