"""Synthetic laboratory dataset generator.

All values are artificial. IP addresses use documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), domains use reserved
``.test`` names, and the AES key is a deliberately public laboratory value.
Nothing here represents a real person, host, credential or incident.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LAB_KEY_HEX = "00112233445566778899aabbccddeeff"
LAB_IV_HEX = "0f0e0d0c0b0a09080706050403020100"
LAB_PLAINTEXT = "ForenX synthetic laboratory reference - case FX-LAB-001"


def _encrypt_lab_plaintext() -> str:
    key = bytes.fromhex(LAB_KEY_HEX)
    iv = bytes.fromhex(LAB_IV_HEX)
    padder = sym_padding.PKCS7(128).padder()
    data = padder.update(LAB_PLAINTEXT.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return (encryptor.update(data) + encryptor.finalize()).hex()


def memory_document() -> dict:
    return {
        "schema": "volatility3",
        "source": "synthetic-volatility3-export",
        "timezone": "UTC",
        "case_id": "FX-LAB-001",
        "processes": [
            {
                "ImageFileName": "winword.exe",
                "PID": 4100,
                "PPID": 1204,
                "CreateTime": "2026-03-14T09:01:10Z",
                "UserName": "LAB\\analyst",
                "Path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                "CommandLine": "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\" /n \"C:\\Users\\analyst\\Documents\\invoice_Q1.docx\"",
            },
            {
                "ImageFileName": "powershell.exe",
                "PID": 4212,
                "PPID": 4100,
                "CreateTime": "2026-03-14T09:01:48Z",
                "UserName": "LAB\\analyst",
                "Path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
            },
            {
                "ImageFileName": "chrome.exe",
                "PID": 3004,
                "PPID": 1288,
                "CreateTime": "2026-03-14T08:55:02Z",
                "UserName": "LAB\\analyst",
                "Path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                "CommandLine": "chrome.exe --profile-directory=Default",
            },
            {
                "ImageFileName": "invoice_update.exe",
                "PID": 4380,
                "PPID": 4212,
                "CreateTime": "2026-03-14T09:02:15Z",
                "UserName": "LAB\\analyst",
                "Path": "C:\\Users\\analyst\\Downloads\\invoice_update.exe",
                "CommandLine": "C:\\Users\\analyst\\Downloads\\invoice_update.exe /silent",
            },
            {
                "ImageFileName": "mimikatz.exe",
                "PID": 4410,
                "PPID": 4212,
                "CreateTime": "2026-03-14T09:03:02Z",
                "UserName": "LAB\\analyst",
                "Path": "C:\\Windows\\Temp\\mimikatz.exe",
                "CommandLine": "C:\\Windows\\Temp\\mimikatz.exe privilege::debug sekurlsa::logonpasswords exit",
            },
        ],
        "connections": [
            {
                "RemoteAddress": "203.0.113.45",
                "RemotePort": 4444,
                "LocalAddress": "10.10.20.15",
                "LocalPort": 51544,
                "PID": 4380,
                "Process": "invoice_update.exe",
                "State": "ESTABLISHED",
                "Proto": "TCP",
                "Time": "2026-03-14T09:02:40Z",
            },
            {
                "RemoteAddress": "198.51.100.23",
                "RemotePort": 80,
                "LocalAddress": "10.10.20.15",
                "LocalPort": 51412,
                "PID": 3004,
                "Process": "chrome.exe",
                "State": "ESTABLISHED",
                "Proto": "TCP",
                "Time": "2026-03-14T08:57:20Z",
            },
            {
                "RemoteAddress": "203.0.113.99",
                "RemotePort": 443,
                "LocalAddress": "10.10.20.15",
                "LocalPort": 51600,
                "PID": 4212,
                "Process": "powershell.exe",
                "State": "ESTABLISHED",
                "Proto": "TCP",
                "Time": "2026-03-14T09:03:30Z",
            },
        ],
    }


def disk_document() -> dict:
    return {
        "schema": "autopsy",
        "source": "synthetic-autopsy-export",
        "timezone": "UTC",
        "files": [
            {
                "path": "C:\\Users\\analyst\\Downloads\\invoice_update.exe",
                "modified": "2026-03-14T08:59:40Z",
                "size": 184320,
                "sha256": "5c1f0f7d8a4a9c6d2f0d4c9d1b3a2e5f60718293a4b5c6d7e8f901234567abcd",
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                "mime_type": "application/x-dosexec",
            },
            {
                "path": "C:\\Users\\analyst\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\updater.lnk",
                "modified": "2026-03-14T09:04:00Z",
                "size": 1180,
                "sha256": "8f14e45fceea167a5a36dedd4bea2543c1d2e3f4a5b6c7d8e9f0123456789abc",
                "mime_type": "application/octet-stream",
            },
            {
                "path": "C:\\Windows\\Temp\\mimikatz.exe",
                "modified": "2026-03-14T09:02:50Z",
                "size": 1253376,
                "sha256": "3c59dc048e8850243be8079a5c74d079b2c3d4e5f60718293a4b5c6d7e8f9012",
                "mime_type": "application/x-dosexec",
            },
            {
                "path": "C:\\Users\\analyst\\Documents\\invoice_Q1.docx",
                "modified": "2026-03-13T17:22:11Z",
                "size": 48211,
                "sha256": "aab3238922bcc25a6f606eb525ffdc56d7e8f9012345678a4b5c6d7e8f901234",
                "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            },
            {
                "path": "C:\\Users\\analyst\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History",
                "modified": "2026-03-14T09:05:10Z",
                "size": 786432,
                "sha256": "c9f0f895fb98ab9159f51fd0297e236d3a4b5c6d7e8f9012345678a4b5c6d7e",
                "mime_type": "application/octet-stream",
            },
        ],
    }


def browser_document() -> dict:
    return {
        "schema": "browser",
        "browser": "Chrome",
        "profile": "Default",
        "timezone": "UTC",
        "history": [
            {"url": "http://198.51.100.23/invoices/Q1", "title": "Q1 invoice portal", "visit_time": "2026-03-14T08:56:10Z", "visit_count": 2},
            {"url": "http://198.51.100.23/files/invoice_update.exe", "title": "Download invoice update", "visit_time": "2026-03-14T08:59:20Z", "visit_count": 1},
            {"url": "https://mail.lab.test/inbox", "title": "Laboratory webmail", "visit_time": "2026-03-14T08:50:00Z", "visit_count": 4},
            {"url": "https://intranet.lab.test/wiki/forensics", "title": "Forensics wiki", "visit_time": "2026-03-13T16:40:00Z", "visit_count": 7},
        ],
        "downloads": [
            {
                "url": "http://198.51.100.23/files/invoice_update.exe",
                "filename": "C:\\Users\\analyst\\Downloads\\invoice_update.exe",
                "start_time": "2026-03-14T08:59:30Z",
                "total_bytes": 184320,
                "received_bytes": 184320,
                "mime_type": "application/x-msdownload",
            }
        ],
        "logins": [
            {"origin_url": "https://mail.lab.test", "username": "analyst", "date_created": "2026-03-14T08:51:00Z", "has_password": True}
        ],
    }


def wifi_document() -> dict:
    return {
        "schema": "wifi",
        "timezone": "UTC",
        "events": [
            {"event_type": "connected", "timestamp": "2026-03-14T08:40:00Z", "ssid": "LAB-FORENX", "profile": "LAB-FORENX", "authentication": "WPA2-Enterprise", "lab_network_id": "LAB-AP-01"},
            {"event_type": "disconnected", "timestamp": "2026-03-14T08:45:00Z", "ssid": "LAB-FORENX", "profile": "LAB-FORENX", "authentication": "WPA2-Enterprise", "lab_network_id": "LAB-AP-01"},
            {"event_type": "connected", "timestamp": "2026-03-14T08:46:00Z", "ssid": "FreeWiFi-Guest", "profile": "FreeWiFi-Guest", "authentication": "Open", "lab_network_id": "LAB-AP-07"},
            {"event_type": "connected", "timestamp": "2026-03-14T09:00:00Z", "ssid": "LAB-FORENX", "profile": "LAB-FORENX", "authentication": "WPA2-Enterprise", "lab_network_id": "LAB-AP-01"},
        ],
    }


def router_document() -> dict:
    return {
        "schema": "router",
        "timezone": "UTC",
        "timestamp": "2026-03-14T09:10:00Z",
        "reference": {
            "system": {"hostname": "lab-router", "remote_admin": "disabled", "firmware": "1.4.2"},
            "acl": [{"name": "WAN_IN", "action": "deny", "src": "any", "dst_port": 22}],
            "nat": [{"name": "web", "external_port": 443, "internal_ip": "10.10.20.10"}],
        },
        "observed": {
            "system": {"hostname": "lab-router", "remote_admin": "enabled", "firmware": "1.4.2"},
            "acl": [{"name": "WAN_IN", "action": "permit", "src": "any", "dst_port": 22}],
            "nat": [
                {"name": "web", "external_port": 443, "internal_ip": "10.10.20.10"},
                {"name": "lab-remote", "external_port": 8443, "internal_ip": "10.10.20.15"},
            ],
        },
    }


def firewall_document() -> dict:
    return {
        "schema": "firewall",
        "timezone": "UTC",
        "logs": [
            {"timestamp": "2026-03-14T09:02:45Z", "src_ip": "10.10.20.15", "dst_ip": "203.0.113.45", "dst_port": 4444, "protocol": "TCP", "action": "allow", "bytes_out": 9182734, "user": "LAB\\analyst", "rule": "LAB-OUT-ALLOW"},
            {"timestamp": "2026-03-14T09:03:35Z", "src_ip": "10.10.20.15", "dst_ip": "203.0.113.99", "dst_port": 443, "protocol": "TCP", "action": "allow", "bytes_out": 41230, "user": "LAB\\analyst", "rule": "LAB-OUT-ALLOW"},
            {"timestamp": "2026-03-14T09:06:00Z", "src_ip": "198.51.100.77", "dst_ip": "10.10.20.15", "dst_port": 3389, "protocol": "TCP", "action": "deny", "bytes_out": 0, "rule": "WAN-IN-DENY"},
            {"timestamp": "2026-03-14T09:07:00Z", "src_ip": "10.10.20.15", "dst_ip": "192.0.2.50", "dst_port": 53, "protocol": "UDP", "action": "allow", "bytes_out": 512, "rule": "DNS-ALLOW"},
        ],
    }


def aes_document() -> dict:
    ciphertext = _encrypt_lab_plaintext()
    return {
        "schema": "aes",
        "timezone": "UTC",
        "candidates": [
            {
                "candidate_id": "CAND-LAB-001",
                "key": LAB_KEY_HEX,
                "key_encoding": "hex",
                "iv": LAB_IV_HEX,
                "iv_encoding": "hex",
                "mode": "CBC",
                "padding": "PKCS7",
                "plaintext": LAB_PLAINTEXT,
                "plaintext_encoding": "utf8",
                "ciphertext": ciphertext,
                "ciphertext_encoding": "hex",
                "timestamp": "2026-03-14T09:15:00Z",
            },
            {
                "candidate_id": "CAND-LAB-002",
                "key": "fffeeeddccbbaa998877665544332211",
                "key_encoding": "hex",
                "iv": LAB_IV_HEX,
                "iv_encoding": "hex",
                "mode": "CBC",
                "padding": "PKCS7",
                "plaintext": LAB_PLAINTEXT,
                "plaintext_encoding": "utf8",
                "ciphertext": ciphertext,
                "ciphertext_encoding": "hex",
                "timestamp": "2026-03-14T09:16:00Z",
            },
        ],
    }


DATASETS = {
    "memory_volatility3.json": ("memory", memory_document),
    "disk_autopsy.json": ("disk", disk_document),
    "browser_history.json": ("browser", browser_document),
    "wifi_events.json": ("wifi", wifi_document),
    "router_config_diff.json": ("router", router_document),
    "firewall_logs.json": ("firewall", firewall_document),
    "aes_lab_reference.json": ("aes", aes_document),
}


def generate(directory: Path) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, (_, factory) in DATASETS.items():
        path = directory / filename
        path.write_text(json.dumps(factory(), indent=2), encoding="utf-8")
        written.append(path)
    readme = directory / "README_SYNTHETIC_DATA.md"
    readme.write_text(
        "# Synthetic laboratory dataset\n\n"
        "Every value in this folder is artificial and generated for the ForenX\n"
        "academic project. IP addresses are from documentation ranges, domains\n"
        "use reserved `.test` names, and the AES key is a public laboratory value.\n"
        "Do not represent this data as a real incident or real evidence.\n",
        encoding="utf-8",
    )
    written.append(readme)
    return written


if __name__ == "__main__":  # pragma: no cover
    from .config import get_settings

    for path in generate(get_settings().synthetic_dir):
        print(path)
