"""Shared forensic heuristics used by analyzers and detection rules.

These lists are investigative leads, not proof of malicious activity.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import PureWindowsPath

EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                   ".jse", ".wsf", ".hta", ".msi", ".jar", ".py", ".sh", ".elf"}
DOCUMENT_EXTS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".txt",
                 ".odt", ".csv", ".md"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso"}
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff"}

SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz.exe", "psexec.exe", "psexesvc.exe", "procdump.exe", "lazagne.exe",
    "cain.exe", "nc.exe", "ncat.exe", "netcat.exe", "socat.exe", "chisel.exe",
    "rclone.exe", "plink.exe", "wce.exe", "gsecdump.exe", "wceaux.dll",
}

SHELL_PROCESS_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "installutil.exe", "msbuild.exe", "wmic.exe", "schtasks.exe",
}

OFFICE_PROCESS_NAMES = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "visio.exe", "onenote.exe",
}

BROWSER_PROCESS_NAMES = {
    "chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "opera.exe", "brave.exe",
}

TEMP_MARKERS = ("\\temp\\", "\\tmp\\", "/tmp/", "\\appdata\\local\\temp\\", "\\windows\\temp\\",
                "\\downloads\\", "/downloads/", "\\$recycle.bin\\", "\\public\\")

PERSISTENCE_MARKERS = (
    "\\currentversion\\run", "\\currentversion\\runonce", "\\startup\\",
    "\\scheduled tasks\\", "\\tasks\\", "/etc/systemd/", "crontab", "\\services\\",
    "launchagents", "launchdaemons",
)

SENSITIVE_ROUTER_DIRECTIVES = (
    "acl", "access-list", "admin", "password", "secret", "route", "nat", "firewall",
    "remote", "ssh", "telnet", "vpn", "dns", "dhcp", "snmp",
)

SUSPICIOUS_CMD_PATTERNS = (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression",
    "iex(", "hidden", "bypass", "amsi", "webclient", "curl ", "wget ", "certutil -urlcache",
    "bitsadmin /transfer", "vssadmin delete", "wevtutil cl",
)

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def lower(value) -> str:
    return str(value or "").strip().lower()


def basename(path: str | None) -> str:
    if not path:
        return ""
    return PureWindowsPath(path).name if "\\" in path else path.replace("\\", "/").split("/")[-1]


def is_temp_path(path: str | None) -> bool:
    text = lower(path)
    return any(marker in text for marker in TEMP_MARKERS)


def is_persistence_path(path: str | None) -> bool:
    text = lower(path)
    return any(marker in text for marker in PERSISTENCE_MARKERS)


def is_public_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        return False
    return not any(address in network for network in PRIVATE_NETWORKS)


def is_private_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in PRIVATE_NETWORKS)


def has_suspicious_command(command: str | None) -> bool:
    text = lower(command)
    return any(pattern in text for pattern in SUSPICIOUS_CMD_PATTERNS)


def file_kind(path: str | None, mime_type: str | None = None) -> str:
    suffix = PureWindowsPath(path or "").suffix.lower()
    if suffix in EXECUTABLE_EXTS:
        return "executable"
    if suffix in ARCHIVE_EXTS:
        return "archive"
    if suffix in DOCUMENT_EXTS:
        return "document"
    if suffix in IMAGE_EXTS:
        return "image"
    mime = lower(mime_type)
    if "executable" in mime:
        return "executable"
    if "archive" in mime or "zip" in mime:
        return "archive"
    if "pdf" in mime or "document" in mime or "text" in mime:
        return "document"
    if "image" in mime:
        return "image"
    return "file"


def extract_domain(url: str | None) -> str | None:
    if not url:
        return None
    text = str(url).strip()
    match = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:?#]+)", text)
    host = match.group(1) if match else text.split("/")[0].split(":")[0]
    host = host.strip().lower().rstrip(".")
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return host if DOMAIN_RE.match(host) or "." in host else None
