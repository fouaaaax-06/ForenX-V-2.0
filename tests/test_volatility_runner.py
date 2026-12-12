from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from forenx.app.pipeline.errors import PipelineInputError
from forenx.app.pipeline import volatility_runner


def test_volatility_uses_only_offline_metadata_plugins(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(volatility_runner, "_volatility_binary", lambda: tmp_path / "vol.exe")

    def fake_run(args, **kwargs):
        calls.append(args)
        if args[-1] == "windows.pslist":
            rows = [
                {
                    "PID": 4,
                    "ImageFileName": "System",
                    "__children": [{"PID": 100, "ImageFileName": "explorer.exe"}],
                }
            ]
        else:
            rows = [{"PID": 100, "ForeignAddr": "203.0.113.10", "ForeignPort": 443}]
        return SimpleNamespace(returncode=0, stdout=json.dumps(rows), stderr="")

    monkeypatch.setattr(volatility_runner.subprocess, "run", fake_run)

    document, warnings = volatility_runner.analyze_windows_memory_image(
        tmp_path / "memory.raw", timeout=15
    )

    assert warnings == []
    assert len(document["plugins"]["windows.pslist"]) == 2
    assert document["plugins"]["windows.netscan"][0]["ForeignAddr"] == "203.0.113.10"
    assert [args[-1] for args in calls] == ["windows.pslist", "windows.netscan"]
    assert all("--offline" in args and "-r" in args and "json" in args for args in calls)
    assert all("--dump" not in args for args in calls)


def test_volatility_errors_when_all_plugins_fail(monkeypatch, tmp_path):
    monkeypatch.setattr(volatility_runner, "_volatility_binary", lambda: tmp_path / "vol.exe")
    monkeypatch.setattr(
        volatility_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="Required symbol table was not found"
        ),
    )

    with pytest.raises(PipelineInputError) as error:
        volatility_runner.analyze_windows_memory_image(tmp_path / "memory.raw", timeout=15)
    assert "required symbols are cached" in str(error.value)
    assert "Required symbol table was not found" in str(error.value)
