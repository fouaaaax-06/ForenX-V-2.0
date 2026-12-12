"""Pipeline stage 4 — artifact relationship linking with NetworkX.

Only evidence-supported links are created. Every relationship carries its
matching criteria, temporal delta, confidence and a human explanation.
Weak temporal proximity is labelled as such and kept at low confidence.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import networkx as nx

from ..analyzers.common import basename, lower
from ..utils.timeutils import human_delta

MAX_RELATIONSHIPS = 5000
_SYMMETRIC = {"file_hash", "shared_domain", "same_configuration", "temporal_cluster"}


def _ts(artifact: dict):
    return artifact.get("timestamp")


def _delta(a: dict, b: dict) -> float | None:
    ta, tb = _ts(a), _ts(b)
    if ta is None or tb is None:
        return None
    return (tb - ta).total_seconds()


def _ev(artifact: dict) -> str:
    return str(artifact.get("source_evidence_id") or "")


def _aid(artifact: dict) -> str:
    return str(artifact.get("artifact_id"))


def _text(artifact: dict) -> str:
    parts = [
        artifact.get("artifact_type"),
        artifact.get("process_name"),
        artifact.get("file_path"),
        artifact.get("domain"),
        artifact.get("ip_address"),
        f"pid {artifact.get('pid')}" if artifact.get("pid") else None,
    ]
    return " · ".join(str(p) for p in parts if p)


def link_artifacts(
    artifacts: list[dict],
    time_window_seconds: int = 300,
    min_confidence: float = 0.35,
) -> tuple[list[dict], dict, list[str]]:
    warnings: list[str] = []
    relationships: list[dict] = []
    seen: set[tuple] = set()

    by_evidence_pid: dict[tuple[str, int], list[dict]] = defaultdict(list)
    by_path: dict[tuple[str, str], list[dict]] = defaultdict(list)
    by_name: dict[tuple[str, str], list[dict]] = defaultdict(list)
    by_hash: dict[str, list[dict]] = defaultdict(list)
    by_domain: dict[str, list[dict]] = defaultdict(list)

    processes = [a for a in artifacts if a.get("artifact_type") == "process"]
    files = [
        a for a in artifacts
        if a.get("artifact_type") in ("file", "executable", "document", "archive", "temp_file", "persistence")
    ]
    networks = [
        a for a in artifacts
        if a.get("artifact_type") in ("network_connection", "firewall_event")
    ]
    downloads = [a for a in artifacts if a.get("artifact_type") == "browser_download"]
    browser_events = [
        a for a in artifacts
        if a.get("artifact_type") in ("browser_history", "browser_download", "browser_login")
    ]
    wifi_events = [a for a in artifacts if a.get("artifact_type") == "wifi_event"]
    router_changes = [a for a in artifacts if a.get("artifact_type") == "router_config_change"]

    for artifact in artifacts:
        if artifact.get("pid") is not None:
            by_evidence_pid[(_ev(artifact), int(artifact["pid"]))].append(artifact)
        if artifact.get("file_path"):
            by_path[(_ev(artifact), lower(artifact["file_path"]))].append(artifact)
            name = lower(basename(artifact["file_path"]))
            if name:
                by_name[(_ev(artifact), name)].append(artifact)
        if artifact.get("file_hash") and len(str(artifact["file_hash"])) >= 32:
            by_hash[str(artifact["file_hash"]).lower()].append(artifact)
        if artifact.get("domain"):
            by_domain[lower(artifact["domain"])].append(artifact)

    def add(source: dict, target: dict, rel_type: str, criteria: dict, confidence: float, explanation: str) -> None:
        if _aid(source) == _aid(target):
            return
        if confidence < min_confidence:
            return
        key = (
            tuple(sorted((_aid(source), _aid(target)))) + (rel_type,)
            if rel_type in _SYMMETRIC
            else (_aid(source), _aid(target), rel_type)
        )
        if key in seen:
            return
        seen.add(key)
        if len(relationships) >= MAX_RELATIONSHIPS:
            return
        delta = _delta(source, target)
        relationships.append(
            {
                "source_artifact_id": _aid(source),
                "target_artifact_id": _aid(target),
                "relationship_type": rel_type,
                "criteria": criteria,
                "time_delta_seconds": delta,
                "confidence": round(confidence, 3),
                "explanation": explanation,
            }
        )

    # 1. Parent / child process relationships
    for process in processes:
        ppid = process.get("ppid")
        if ppid is None:
            continue
        for parent in by_evidence_pid.get((_ev(process), int(ppid)), []):
            if parent is process or parent.get("artifact_type") != "process":
                continue
            add(
                parent, process, "parent_child",
                {"parent_pid": ppid, "child_pid": process.get("pid"), "evidence": _ev(process)},
                0.9,
                f"Process {process.get('process_name') or process.get('pid')} declares PPID {ppid}, "
                f"matching {parent.get('process_name') or ppid} in the same memory source.",
            )

    # 2. Process image on disk
    for process in processes:
        path = process.get("file_path")
        if not path:
            continue
        candidates = [c for c in by_path.get((_ev(process), lower(path)), []) if c is not process]
        confidence, criteria = 0.0, {}
        if candidates:
            confidence = 0.9
            criteria = {"file_path": path, "match": "exact_path"}
        else:
            name = lower(basename(path))
            candidates = [
                c for c in by_name.get((_ev(process), name), [])
                if c is not process and c.get("artifact_type") in ("file", "executable", "temp_file", "persistence")
            ]
            if candidates:
                confidence = 0.65
                criteria = {"basename": name, "match": "basename"}
        if not candidates:
            continue
        target = candidates[0]
        delta = _delta(process, target)
        if delta is not None and abs(delta) > time_window_seconds:
            continue
        add(
            process, target, "process_file", criteria, confidence,
            f"Process image {basename(path)} matches a disk artifact"
            + (f" within {human_delta(delta)}." if delta is not None else "."),
        )

    # 3. Process ↔ network connection
    for network in networks:
        pid = network.get("pid")
        if pid is None:
            continue
        for process in by_evidence_pid.get((_ev(network), int(pid)), []):
            if process.get("artifact_type") != "process":
                continue
            delta = _delta(process, network)
            if delta is not None and abs(delta) > time_window_seconds:
                continue
            add(
                process, network, "process_network",
                {"pid": pid, "remote_ip": network.get("ip_address"), "remote_port": network.get("port")},
                0.8,
                f"Network endpoint {network.get('ip_address')}:{network.get('port') or ''} is attributed to PID {pid} "
                f"({process.get('process_name') or 'unknown process'}) in the same evidence source.",
            )

    # 4. Identical file hashes
    for digest, group in by_hash.items():
        unique = {_aid(item): item for item in group}
        items = list(unique.values())
        for index in range(min(len(items), 10)):
            for other in range(index + 1, min(len(items), 10)):
                a, b = items[index], items[other]
                add(
                    a, b, "file_hash",
                    {"sha256": digest},
                    0.95,
                    f"Identical SHA-256 digest {digest[:16]}… observed in both artifacts, supporting the same file identity.",
                )

    # 5. Browser download → execution / file creation
    for download in downloads:
        meta = download.get("metadata") or {}
        name = lower(basename(meta.get("filename") or download.get("file_path") or ""))
        if not name:
            continue
        targets = [
            item for item in by_name.get((_ev(download), name), [])
            if item is not download
        ]
        for target in targets[:5]:
            delta = _delta(download, target)
            if delta is None or delta < -60 or delta > max(time_window_seconds, 3600):
                continue
            add(
                download, target, "download_execution",
                {"filename": name, "download_artifact": _aid(download)},
                0.7,
                f"A file named {name} was downloaded and a related artifact appears {human_delta(delta)} later. "
                "This is a temporal/name correlation, not proof of execution.",
            )

    # 6. Shared domains between browser and network evidence
    for domain, group in by_domain.items():
        if not domain:
            continue
        browser_items = [a for a in group if a.get("artifact_type") in ("browser_history", "browser_download")]
        network_items = [a for a in group if a.get("artifact_type") in ("network_connection", "firewall_event")]
        for browser_item in browser_items[:10]:
            for network_item in network_items[:5]:
                add(
                    browser_item, network_item, "shared_domain",
                    {"domain": domain},
                    0.55,
                    f"Browser and network artifacts both reference domain {domain}; "
                    "the domain alone does not establish causation.",
                )

    # 7. Wi-Fi connection temporal proximity (explicitly weak)
    connected = [
        event for event in wifi_events
        if (event.get("metadata") or {}).get("event_type") == "connected"
    ]
    for event in connected[:20]:
        if event.get("timestamp") is None:
            continue
        for network in networks:
            delta = _delta(event, network)
            if delta is None or not 0 <= delta <= 300:
                continue
            add(
                event, network, "wifi_temporal",
                {"ssid": (event.get("metadata") or {}).get("ssid"), "max_seconds": 300},
                0.4,
                "A successful Wi-Fi connection precedes this network event by less than five minutes. "
                "This is temporal proximity only; interface attribution is required to confirm the path.",
            )
            break

    # 8. Router changes belonging to the same configuration section
    sections: dict[str, list[dict]] = defaultdict(list)
    for change in router_changes:
        sections[str((change.get("metadata") or {}).get("section") or "config")].append(change)
    for section, items in sections.items():
        for index in range(min(len(items) - 1, 10)):
            add(
                items[index], items[index + 1], "same_configuration",
                {"section": section},
                0.8,
                f"Both changes affect router configuration section '{section}'.",
            )

    # 9. Suspicious events in a short window across independent sources
    suspicious = sorted(
        [a for a in artifacts if a.get("is_suspicious") and a.get("timestamp") is not None],
        key=lambda item: item["timestamp"],
    )
    window = 120
    cluster_count = 0
    for index, first in enumerate(suspicious):
        if cluster_count >= 100:
            break
        for second in suspicious[index + 1:]:
            delta = _delta(first, second)
            if delta is None or delta > window:
                break
            if _ev(first) == _ev(second):
                continue
            if first.get("artifact_type") == second.get("artifact_type"):
                continue
            add(
                first, second, "temporal_cluster",
                {"window_seconds": window, "source_a": _ev(first), "source_b": _ev(second)},
                0.45,
                "Two suspicious artifacts from independent evidence sources occur within two minutes. "
                "Temporal proximity alone is not proof of causation.",
            )
            cluster_count += 1

    relationships.sort(key=lambda item: item["confidence"], reverse=True)

    # NetworkX graph metrics for the result builder / UI
    graph = nx.Graph()
    for artifact in artifacts:
        graph.add_node(_aid(artifact), artifact_type=artifact.get("artifact_type"))
    for relationship in relationships:
        graph.add_edge(
            relationship["source_artifact_id"],
            relationship["target_artifact_id"],
            weight=relationship["confidence"],
            type=relationship["relationship_type"],
        )
    components = list(nx.connected_components(graph)) if graph.number_of_nodes() else []
    largest = max((len(component) for component in components), default=0)
    stats = {
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "components": len(components),
        "largest_component": largest,
        "isolated_nodes": sum(1 for node in graph.nodes if graph.degree(node) == 0),
        "density": round(nx.density(graph), 4) if graph.number_of_nodes() > 1 else 0.0,
    }
    if len(relationships) >= MAX_RELATIONSHIPS:
        warnings.append("Relationship limit reached; some candidate links were not persisted.")
    if not relationships:
        warnings.append("No evidence-supported relationships met the confidence threshold.")
    return relationships, stats, warnings
