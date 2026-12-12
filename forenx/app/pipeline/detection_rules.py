"""Pipeline stage 5 — configurable detection rules.

Rules are investigative indicators, not verdicts. Each finding explains the
evidence, its confidence and recommended next steps. New rules can be added by
registering a definition + evaluator without changing the pipeline core.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from ..analyzers.common import (
    BROWSER_PROCESS_NAMES,
    OFFICE_PROCESS_NAMES,
    SHELL_PROCESS_NAMES,
    SUSPICIOUS_PROCESS_NAMES,
    is_public_ip,
    is_temp_path,
    lower,
)

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class FindingDraft:
    rule_key: str
    rule_name: str
    severity: str
    category: str
    artifact_ids: list[str]
    explanation: str
    recommendation: str
    confidence: float
    meta: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "rule_key": self.rule_key,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "category": self.category,
            "artifact_ids": self.artifact_ids,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "confidence": round(max(0.0, min(1.0, self.confidence)), 3),
            "meta": self.meta,
        }


BUILTIN_RULES: list[dict] = [
    {
        "rule_key": "FX-R001",
        "name": "Suspicious process execution",
        "description": "A process carries indicators such as a known tool name, a temporary image path, an obfuscated command line or hidden status.",
        "category": "memory",
        "severity": "high",
        "conditions": {"watchlist": sorted(SUSPICIOUS_PROCESS_NAMES), "require_reason": True},
        "required_artifacts": ["process"],
        "confidence": 0.65,
        "explanation": "Process-level indicators are leads. A process name or path alone does not prove malicious execution.",
        "recommendation": "Verify the binary hash against a trusted reference, review the parent process and command line, and examine the file on disk.",
    },
    {
        "rule_key": "FX-R002",
        "name": "Unusual parent-child process relationship",
        "description": "A document or browser process spawned a command interpreter or scripting host.",
        "category": "memory",
        "severity": "high",
        "conditions": {"parents": sorted(OFFICE_PROCESS_NAMES | BROWSER_PROCESS_NAMES), "children": sorted(SHELL_PROCESS_NAMES)},
        "required_artifacts": ["process", "parent_child relationship"],
        "confidence": 0.8,
        "explanation": "This parent-child pattern is frequently associated with phishing or exploitation, but legitimate macros and browser integrations exist.",
        "recommendation": "Review the child command line, the document or URL that triggered it, and subsequent file/network activity.",
    },
    {
        "rule_key": "FX-R003",
        "name": "Executable appearing after a browser download",
        "description": "A downloaded file name is followed by a matching file or process artifact.",
        "category": "browser",
        "severity": "high",
        "conditions": {"max_seconds": 3600},
        "required_artifacts": ["browser_download", "download_execution relationship"],
        "confidence": 0.7,
        "explanation": "The link is based on file-name and temporal correlation. It does not prove the downloaded file executed.",
        "recommendation": "Hash the downloaded file, confirm execution through process or prefetch evidence, and review the source domain.",
    },
    {
        "rule_key": "FX-R004",
        "name": "Executable in temporary or download location",
        "description": "An executable image or file resides in a temporary, download or recycle-bin location.",
        "category": "disk",
        "severity": "medium",
        "conditions": {"locations": ["temp", "downloads", "recycle"]},
        "required_artifacts": ["process", "executable", "file"],
        "confidence": 0.6,
        "explanation": "Temporary locations are commonly used by installers and updaters; location alone is not malicious.",
        "recommendation": "Check signature/hash, creation time, associated process and whether the file persists after reboot.",
    },
    {
        "rule_key": "FX-R005",
        "name": "Unexpected external network connection",
        "description": "An external endpoint is combined with an unusual port, a suspicious process or a large transfer.",
        "category": "network",
        "severity": "medium",
        "conditions": {"common_ports": [80, 443, 53, 123], "large_transfer_bytes": 5242880},
        "required_artifacts": ["network_connection", "firewall_event"],
        "confidence": 0.55,
        "explanation": "An IP address or port alone is weak evidence. This rule requires at least one additional indicator.",
        "recommendation": "Enrich the endpoint through approved offline threat-intelligence sources and correlate with process and DNS evidence.",
    },
    {
        "rule_key": "FX-R006",
        "name": "Process-to-network correlation",
        "description": "A network connection is attributed to a specific PID and process in the same evidence source.",
        "category": "network",
        "severity": "medium",
        "conditions": {"min_relationship_confidence": 0.75},
        "required_artifacts": ["process", "network_connection", "process_network relationship"],
        "confidence": 0.8,
        "explanation": "PID attribution links the endpoint to a process at capture time; it does not establish intent.",
        "recommendation": "Inspect the process image, command line, user context and destination reputation.",
    },
    {
        "rule_key": "FX-R007",
        "name": "Router configuration change",
        "description": "Observed router configuration differs from the reference; security-relevant directives are highlighted.",
        "category": "router",
        "severity": "high",
        "conditions": {"sensitive_directives": ["acl", "admin", "route", "nat", "firewall", "remote"]},
        "required_artifacts": ["router_config_change"],
        "confidence": 0.85,
        "explanation": "Configuration changes are not automatically malicious. They may be authorized maintenance.",
        "recommendation": "Compare against change-control records, review administrative access logs and validate the affected directives.",
    },
    {
        "rule_key": "FX-R008",
        "name": "Suspicious persistence artifact",
        "description": "A file or artifact is located in a known autostart, scheduled-task or service location.",
        "category": "persistence",
        "severity": "high",
        "conditions": {"markers": ["run", "startup", "scheduled tasks", "systemd", "crontab"]},
        "required_artifacts": ["persistence", "file", "executable"],
        "confidence": 0.65,
        "explanation": "Persistence locations are legitimate for many applications; the referenced binary and signer must be validated.",
        "recommendation": "Identify the binary, verify its signature and hash, and determine when the persistence entry was created.",
    },
    {
        "rule_key": "FX-R009",
        "name": "Burst of related events",
        "description": "At least five artifacts occur within a two-minute window across multiple sources or types.",
        "category": "correlation",
        "severity": "medium",
        "conditions": {"window_seconds": 120, "min_events": 5, "min_sources": 2},
        "required_artifacts": ["timestamped artifacts"],
        "confidence": 0.6,
        "explanation": "A burst demonstrates correlation in time, not causation. Benign activity can cluster.",
        "recommendation": "Reconstruct the sequence, identify the initiating process/user and check for a plausible benign explanation.",
    },
    {
        "rule_key": "FX-R010",
        "name": "AES laboratory candidate validated",
        "description": "A candidate AES key reproduced the supplied laboratory plaintext/ciphertext exactly.",
        "category": "aes",
        "severity": "low",
        "conditions": {"require_exact_match": True},
        "required_artifacts": ["aes_validation"],
        "confidence": 1.0,
        "explanation": "Validation proves the key matches the artificial laboratory reference. It does not imply malicious use or compromise.",
        "recommendation": "Record the validated candidate in the report with its masked value and reference the laboratory dataset.",
    },
    {
        "rule_key": "FX-R011",
        "name": "Possible data transfer",
        "description": "Firewall telemetry records a large outbound transfer to a public address.",
        "category": "network",
        "severity": "medium",
        "conditions": {"threshold_bytes": 5242880},
        "required_artifacts": ["firewall_event"],
        "confidence": 0.55,
        "explanation": "Large transfers are common (updates, backups, cloud sync). Volume alone does not indicate exfiltration.",
        "recommendation": "Identify the user, process and destination, and compare with expected business or laboratory traffic.",
    },
    {
        "rule_key": "FX-R012",
        "name": "Unusual browser activity",
        "description": "The browser downloaded an executable, stored a credential for an origin, or contacted an unusually broad set of domains.",
        "category": "browser",
        "severity": "medium",
        "conditions": {"domain_threshold": 20},
        "required_artifacts": ["browser_history", "browser_download", "browser_login"],
        "confidence": 0.55,
        "explanation": "Browser metadata can be explained by normal user activity; credentials are never displayed.",
        "recommendation": "Review download source, visit sequence and account activity. Never extract or reuse stored credentials.",
    },
]


EVALUATORS: dict[str, Callable[[dict, dict], list[FindingDraft]]] = {}


def register(rule_key: str):
    def decorator(func: Callable[[dict, dict], list[FindingDraft]]):
        EVALUATORS[rule_key] = func
        return func

    return decorator


def _by_id(ctx: dict) -> dict:
    return ctx["by_id"]


def _ev(artifact: dict) -> str:
    return str(artifact.get("source_evidence_id") or "")


def _unique(values):
    seen, result = set(), []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


@register("FX-R001")
def rule_suspicious_process(ctx: dict, rule: dict) -> list[FindingDraft]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") != "process":
            continue
        if not artifact.get("suspicion_reasons"):
            continue
        groups[(_ev(artifact), lower(artifact.get("process_name")) or "unknown")].append(artifact)
    findings = []
    for (evidence, name), items in groups.items():
        reasons = _unique(reason for item in items for reason in (item.get("suspicion_reasons") or []))
        severe = any(
            token in lower(reason)
            for reason in reasons
            for token in ("credential", "obfuscation", "hidden", "remote-control", "tooling")
        )
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity="high" if severe else rule["severity"],
                category=rule["category"],
                artifact_ids=[item["artifact_id"] for item in items],
                explanation=f"Process '{name}' (evidence {evidence}) carries {len(reasons)} indicator(s): "
                            + "; ".join(reasons[:6]),
                recommendation=rule["recommendation"],
                confidence=min(0.95, max(item.get("confidence", 0.6) for item in items) * 0.95),
                meta={"process": name, "reasons": reasons, "evidence": evidence},
            )
        )
    return findings


@register("FX-R002")
def rule_parent_child(ctx: dict, rule: dict) -> list[FindingDraft]:
    parents = set(rule.get("conditions", {}).get("parents") or [])
    children = set(rule.get("conditions", {}).get("children") or [])
    findings = []
    for relationship in ctx["relationships"]:
        if relationship.get("relationship_type") != "parent_child":
            continue
        parent = _by_id(ctx).get(relationship["source_artifact_id"])
        child = _by_id(ctx).get(relationship["target_artifact_id"])
        if not parent or not child:
            continue
        parent_name = lower(parent.get("process_name"))
        child_name = lower(child.get("process_name"))
        if parent_name in parents and child_name in children:
            findings.append(
                FindingDraft(
                    rule_key=rule["rule_key"],
                    rule_name=rule["rule_name"],
                    severity=rule["severity"],
                    category=rule["category"],
                    artifact_ids=[parent["artifact_id"], child["artifact_id"]],
                    explanation=f"{parent_name} spawned {child_name} (PID {child.get('pid')}, PPID {child.get('ppid')}). "
                                "This relationship is unusual for normal user browsing or document handling.",
                    recommendation=rule["recommendation"],
                    confidence=0.8,
                    meta={"parent": parent_name, "child": child_name},
                )
            )
    return findings


@register("FX-R003")
def rule_download_execution(ctx: dict, rule: dict) -> list[FindingDraft]:
    findings = []
    for relationship in ctx["relationships"]:
        if relationship.get("relationship_type") != "download_execution":
            continue
        download = _by_id(ctx).get(relationship["source_artifact_id"])
        target = _by_id(ctx).get(relationship["target_artifact_id"])
        if not download or not target:
            continue
        filename = (download.get("metadata") or {}).get("filename") or download.get("file_path")
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity=rule["severity"],
                category=rule["category"],
                artifact_ids=[download["artifact_id"], target["artifact_id"]],
                explanation=f"Browser download '{filename}' is followed by a related artifact "
                            f"({target.get('artifact_type')}: {target.get('file_path') or target.get('process_name')}). "
                            "The link is name/time based and does not prove execution.",
                recommendation=rule["recommendation"],
                confidence=min(0.85, relationship.get("confidence", 0.7)),
                meta={"filename": filename},
            )
        )
    return findings


@register("FX-R004")
def rule_temp_executable(ctx: dict, rule: dict) -> list[FindingDraft]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") not in ("process", "executable", "temp_file", "file"):
            continue
        path = artifact.get("file_path")
        if not is_temp_path(path):
            continue
        suffix = lower(path).rsplit(".", 1)[-1] if path and "." in path else ""
        if suffix not in ("exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "msi"):
            continue
        groups[_ev(artifact)].append(artifact)
    return [
        FindingDraft(
            rule_key=rule["rule_key"],
            rule_name=rule["rule_name"],
            severity=rule["severity"],
            category=rule["category"],
            artifact_ids=[item["artifact_id"] for item in items][:30],
            explanation=f"{len(items)} executable artifact(s) in this evidence source reside in temporary/download locations. "
                        "This is a location-based indicator and may be benign.",
            recommendation=rule["recommendation"],
            confidence=0.6,
            meta={"count": len(items)},
        )
        for items in groups.values()
    ]


@register("FX-R005")
def rule_external_network(ctx: dict, rule: dict) -> list[FindingDraft]:
    common_ports = set(rule.get("conditions", {}).get("common_ports") or [80, 443, 53, 123])
    large = int(rule.get("conditions", {}).get("large_transfer_bytes") or 5 * 1024 * 1024)
    process_reasons: dict[tuple[str, int], list[str]] = {}
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") == "process" and artifact.get("pid") is not None:
            process_reasons[(_ev(artifact), int(artifact["pid"]))] = artifact.get("suspicion_reasons") or []

    groups: dict[str, list[dict]] = defaultdict(list)
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") not in ("network_connection", "firewall_event"):
            continue
        meta = artifact.get("metadata") or {}
        external = bool(meta.get("external") or meta.get("external_destination") or is_public_ip(artifact.get("ip_address")))
        if not external:
            continue
        try:
            bytes_out = int(meta.get("bytes_out") or 0)
        except (TypeError, ValueError):
            bytes_out = 0
        unusual_port = artifact.get("port") is not None and int(artifact["port"]) not in common_ports
        suspicious_process = bool(
            artifact.get("pid") is not None
            and process_reasons.get((_ev(artifact), int(artifact["pid"])))
        )
        blocked = lower(meta.get("action")) in ("deny", "drop", "blocked")
        if not (unusual_port or suspicious_process or bytes_out >= large or blocked):
            continue
        groups[_ev(artifact)].append(artifact)

    findings = []
    for evidence, items in groups.items():
        indicators = []
        if any(item.get("port") not in (None, *common_ports) for item in items):
            indicators.append("uncommon destination port")
        if any((item.get("metadata") or {}).get("bytes_out", 0) >= large for item in items):
            indicators.append("large outbound volume")
        if any(item.get("pid") is not None and process_reasons.get((_ev(item), int(item["pid"]))) for item in items):
            indicators.append("attributed to a suspicious process")
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity=rule["severity"],
                category=rule["category"],
                artifact_ids=[item["artifact_id"] for item in items][:30],
                explanation=f"{len(items)} external network artifact(s) with additional indicators: "
                            + ", ".join(indicators) + ". A destination address alone is not proof of compromise.",
                recommendation=rule["recommendation"],
                confidence=0.55,
                meta={"indicators": indicators, "evidence": evidence},
            )
        )
    return findings


@register("FX-R006")
def rule_process_network(ctx: dict, rule: dict) -> list[FindingDraft]:
    threshold = float(rule.get("conditions", {}).get("min_relationship_confidence") or 0.75)
    groups: dict[str, list[dict]] = defaultdict(list)
    for relationship in ctx["relationships"]:
        if relationship.get("relationship_type") != "process_network":
            continue
        if relationship.get("confidence", 0) < threshold:
            continue
        groups[_ev(_by_id(ctx).get(relationship["source_artifact_id"], {}))].append(relationship)
    findings = []
    for evidence, rels in groups.items():
        ids = _unique(
            [rel["source_artifact_id"] for rel in rels] + [rel["target_artifact_id"] for rel in rels]
        )
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity=rule["severity"],
                category=rule["category"],
                artifact_ids=ids[:40],
                explanation=f"{len(rels)} process/network attribution(s) were established from PID evidence in {evidence}.",
                recommendation=rule["recommendation"],
                confidence=0.8,
                meta={"relationships": len(rels)},
            )
        )
    return findings


@register("FX-R007")
def rule_router_change(ctx: dict, rule: dict) -> list[FindingDraft]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") == "router_config_change":
            groups[_ev(artifact)].append(artifact)
    findings = []
    for evidence, items in groups.items():
        sensitive = [item for item in items if (item.get("metadata") or {}).get("sensitive")]
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity="high" if sensitive else "low",
                category=rule["category"],
                artifact_ids=[item["artifact_id"] for item in items][:60],
                explanation=f"{len(items)} configuration difference(s) detected, {len(sensitive)} affecting "
                            "security-relevant directives. Configuration changes are not automatically malicious.",
                recommendation=rule["recommendation"],
                confidence=0.85,
                meta={"changes": len(items), "sensitive": len(sensitive)},
            )
        )
    return findings


@register("FX-R008")
def rule_persistence(ctx: dict, rule: dict) -> list[FindingDraft]:
    items = [
        artifact for artifact in ctx["artifacts"]
        if artifact.get("artifact_type") == "persistence"
        or any("persistence" in lower(reason) for reason in (artifact.get("suspicion_reasons") or []))
    ]
    if not items:
        return []
    executable = [item for item in items if lower(item.get("file_path")).endswith((".exe", ".dll", ".ps1", ".bat", ".vbs", ".js"))]
    return [
        FindingDraft(
            rule_key=rule["rule_key"],
            rule_name=rule["rule_name"],
            severity=rule["severity"] if executable else "medium",
            category=rule["category"],
            artifact_ids=[item["artifact_id"] for item in items][:40],
            explanation=f"{len(items)} artifact(s) reference known persistence locations"
                        + (f", including {len(executable)} executable/script file(s)." if executable else "."),
            recommendation=rule["recommendation"],
            confidence=0.65,
            meta={"count": len(items), "executables": len(executable)},
        )
    ]


@register("FX-R009")
def rule_event_burst(ctx: dict, rule: dict) -> list[FindingDraft]:
    window = int(rule.get("conditions", {}).get("window_seconds") or 120)
    minimum = int(rule.get("conditions", {}).get("min_events") or 5)
    min_sources = int(rule.get("conditions", {}).get("min_sources") or 2)
    timed = sorted(
        [a for a in ctx["artifacts"] if a.get("timestamp") is not None],
        key=lambda item: item["timestamp"],
    )
    findings: list[FindingDraft] = []
    used: set[str] = set()
    for start in range(len(timed)):
        cluster = []
        base = timed[start]["timestamp"]
        for candidate in timed[start:]:
            delta = (candidate["timestamp"] - base).total_seconds()
            if delta > window:
                break
            if candidate["artifact_id"] in used:
                continue
            cluster.append(candidate)
        if len(cluster) < minimum:
            continue
        sources = {_ev(item) for item in cluster}
        types = {item.get("artifact_type") for item in cluster}
        if len(sources) < min_sources and len(types) < 3:
            continue
        ids = [item["artifact_id"] for item in cluster][:25]
        used.update(ids)
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity=rule["severity"],
                category=rule["category"],
                artifact_ids=ids,
                explanation=f"{len(cluster)} artifacts across {len(sources)} evidence source(s) and {len(types)} type(s) "
                            f"occur within {window} seconds. Temporal correlation is not proof of causation.",
                recommendation=rule["recommendation"],
                confidence=0.6,
                meta={"events": len(cluster), "sources": len(sources), "types": sorted(t for t in types if t)},
            )
        )
        if len(findings) >= 3:
            break
    return findings


@register("FX-R010")
def rule_aes_validated(ctx: dict, rule: dict) -> list[FindingDraft]:
    findings = []
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") != "aes_validation":
            continue
        meta = artifact.get("metadata") or {}
        validation = meta.get("validation") or {}
        if not validation.get("valid"):
            continue
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity=rule["severity"],
                category=rule["category"],
                artifact_ids=[artifact["artifact_id"]],
                explanation=f"Candidate {meta.get('candidate_id')} ({validation.get('key_length')}-bit AES-{validation.get('mode')}) "
                            f"reproduced the laboratory reference exactly. Masked key: {validation.get('masked_key')}; "
                            f"fingerprint: {validation.get('key_fingerprint')}.",
                recommendation=rule["recommendation"],
                confidence=1.0,
                meta={
                    "candidate_id": meta.get("candidate_id"),
                    "key_length": validation.get("key_length"),
                    "mode": validation.get("mode"),
                    "masked_key": validation.get("masked_key"),
                    "fingerprint": validation.get("key_fingerprint"),
                },
            )
        )
    return findings


@register("FX-R011")
def rule_data_transfer(ctx: dict, rule: dict) -> list[FindingDraft]:
    threshold = int(rule.get("conditions", {}).get("threshold_bytes") or 5 * 1024 * 1024)
    items = []
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") != "firewall_event":
            continue
        meta = artifact.get("metadata") or {}
        try:
            bytes_out = int(meta.get("bytes_out") or 0)
        except (TypeError, ValueError):
            bytes_out = 0
        if bytes_out >= threshold and (meta.get("external_destination") or is_public_ip(artifact.get("ip_address"))):
            items.append((artifact, bytes_out))
    if not items:
        return []
    largest = max(size for _, size in items)
    return [
        FindingDraft(
            rule_key=rule["rule_key"],
            rule_name=rule["rule_name"],
            severity="high" if largest >= 50 * 1024 * 1024 else "medium",
            category=rule["category"],
            artifact_ids=[artifact["artifact_id"] for artifact, _ in items][:30],
            explanation=f"{len(items)} external transfer(s) exceed {threshold // (1024 * 1024)} MB "
                        f"(largest {largest / (1024 * 1024):.1f} MB). Volume alone is not evidence of exfiltration.",
            recommendation=rule["recommendation"],
            confidence=0.55,
            meta={"count": len(items), "largest_bytes": largest},
        )
    ]


@register("FX-R012")
def rule_browser_activity(ctx: dict, rule: dict) -> list[FindingDraft]:
    threshold = int(rule.get("conditions", {}).get("domain_threshold") or 20)
    groups: dict[str, list[dict]] = defaultdict(list)
    for artifact in ctx["artifacts"]:
        if artifact.get("artifact_type") not in ("browser_history", "browser_download", "browser_login"):
            continue
        groups[_ev(artifact)].append(artifact)
    findings = []
    for evidence, items in groups.items():
        exe_downloads = [
            item for item in items
            if item.get("artifact_type") == "browser_download"
            and lower((item.get("metadata") or {}).get("filename") or item.get("file_path")).endswith(
                (".exe", ".msi", ".scr", ".bat", ".ps1", ".zip", ".rar", ".7z")
            )
        ]
        logins = [
            item for item in items
            if item.get("artifact_type") == "browser_login" and (item.get("metadata") or {}).get("has_password")
        ]
        domains = {lower(item.get("domain")) for item in items if item.get("domain")}
        if not exe_downloads and not logins and len(domains) < threshold:
            continue
        reasons = []
        if exe_downloads:
            reasons.append(f"{len(exe_downloads)} executable/archive download(s)")
        if logins:
            reasons.append(f"{len(logins)} stored credential reference(s) (values masked)")
        if len(domains) >= threshold:
            reasons.append(f"{len(domains)} distinct domains")
        ids = [item["artifact_id"] for item in exe_downloads + logins][:30] or [
            item["artifact_id"] for item in items[:20]
        ]
        findings.append(
            FindingDraft(
                rule_key=rule["rule_key"],
                rule_name=rule["rule_name"],
                severity="medium" if (exe_downloads or logins) else "low",
                category=rule["category"],
                artifact_ids=ids,
                explanation=f"Browser activity in {evidence} includes " + "; ".join(reasons) + ".",
                recommendation=rule["recommendation"],
                confidence=0.55,
                meta={"downloads": len(exe_downloads), "logins": len(logins), "domains": len(domains)},
            )
        )
    return findings


def get_rule_definition(rule_key: str) -> dict | None:
    return next((rule for rule in BUILTIN_RULES if rule["rule_key"] == rule_key), None)


def build_context(artifacts: list[dict], relationships: list[dict]) -> dict:
    by_id = {artifact["artifact_id"]: artifact for artifact in artifacts}
    by_type: dict[str, list[dict]] = defaultdict(list)
    by_evidence: dict[str, list[dict]] = defaultdict(list)
    for artifact in artifacts:
        by_type[artifact.get("artifact_type", "unknown")].append(artifact)
        by_evidence[str(artifact.get("source_evidence_id"))].append(artifact)
    return {
        "artifacts": artifacts,
        "relationships": relationships,
        "by_id": by_id,
        "by_type": by_type,
        "by_evidence": by_evidence,
    }


def evaluate_rules(
    artifacts: list[dict],
    relationships: list[dict],
    overrides: dict[str, dict] | None = None,
) -> tuple[list[dict], list[str]]:
    overrides = overrides or {}
    context = build_context(artifacts, relationships)
    findings: list[dict] = []
    warnings: list[str] = []
    seen: set[tuple] = set()
    for definition in BUILTIN_RULES:
        override = overrides.get(definition["rule_key"], {})
        if override.get("enabled") is False:
            continue
        rule = dict(definition)
        rule.setdefault("rule_name", rule.get("name", rule.get("rule_key", "")))
        if override.get("severity"):
            rule["severity"] = override["severity"]
        if override.get("confidence") is not None:
            rule["confidence"] = override["confidence"]
        if override.get("conditions"):
            rule["conditions"] = {**(rule.get("conditions") or {}), **override["conditions"]}
        evaluator = EVALUATORS.get(rule["rule_key"])
        if not evaluator:
            warnings.append(f"No evaluator registered for {rule['rule_key']}")
            continue
        try:
            drafts = evaluator(context, rule)
        except Exception as exc:
            warnings.append(f"Rule {rule['rule_key']} failed: {type(exc).__name__}")
            continue
        for draft in drafts:
            key = (draft.rule_key, tuple(sorted(draft.artifact_ids)))
            if key in seen:
                continue
            seen.add(key)
            findings.append(draft.as_dict())
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    findings.sort(key=lambda item: (order.get(item["severity"], 9), -item["confidence"]))
    return findings, warnings
