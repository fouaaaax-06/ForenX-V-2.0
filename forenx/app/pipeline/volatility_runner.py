"""Offline, allowlisted Volatility 3 analysis for Windows memory images."""

from __future__ import annotations

import json
import os
import subprocess
import sysconfig
from pathlib import Path

from .errors import PipelineInputError

_PLUGINS = ("windows.pslist", "windows.netscan")


def _volatility_binary() -> Path:
    scripts = Path(sysconfig.get_path("scripts"))
    executable = scripts / ("vol.exe" if os.name == "nt" else "vol")
    if not executable.is_file():
        raise PipelineInputError(
            "Volatility 3 CLI is unavailable. Install Volatility 3 in the same Python environment as ForenX."
        )
    return executable


def _flatten_rows(rows: list) -> list[dict]:
    flattened: list[dict] = []
    pending = list(reversed(rows))
    while pending:
        row = pending.pop()
        if not isinstance(row, dict):
            continue
        children = row.pop("__children", [])
        flattened.append(row)
        if isinstance(children, list):
            pending.extend(reversed(children))
    return flattened


def _run_plugin(binary: Path, image: Path, plugin: str, timeout: int) -> list[dict]:
    try:
        result = subprocess.run(
            [
                str(binary), "--offline", "-q", "-r", "json",
                "-f", str(image), plugin,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise PipelineInputError(
            f"Volatility plugin '{plugin}' exceeded the {timeout}-second analysis timeout."
        ) from exc
    except OSError as exc:
        raise PipelineInputError(
            f"Could not start Volatility plugin '{plugin}': {exc}"
        ) from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        detail = " ".join(detail.split())[:600]
        raise PipelineInputError(
            f"Volatility plugin '{plugin}' failed with exit code {result.returncode}"
            + (f": {detail}" if detail else ".")
        )
    try:
        rows = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PipelineInputError(
            f"Volatility plugin '{plugin}' did not return valid JSON."
        ) from exc
    if not isinstance(rows, list):
        raise PipelineInputError(
            f"Volatility plugin '{plugin}' returned an unexpected JSON structure."
        )
    return _flatten_rows(rows)


def analyze_windows_memory_image(image: Path, timeout: int) -> tuple[dict, list[str]]:
    """Run fixed, offline plugins that report process and socket metadata only."""
    binary = _volatility_binary()
    output: dict[str, list[dict]] = {}
    warnings: list[str] = []
    for plugin in _PLUGINS:
        try:
            output[plugin] = _run_plugin(binary, image, plugin, timeout)
        except PipelineInputError as exc:
            warnings.append(str(exc))

    processes = output.get("windows.pslist", [])
    connections = output.get("windows.netscan", [])
    if not processes and not connections:
        detail = " ".join(warnings) or "The selected plugins returned no records."
        raise PipelineInputError(
            "Volatility could not produce analyzable results from this memory image. "
            f"Check that it is a supported Windows image and required symbols are cached; {detail}"
        )

    document = {
        "schema": "volatility3",
        "plugins": output,
        "source": "volatility3",
    }
    return document, warnings
