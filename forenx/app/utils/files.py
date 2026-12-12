"""Safe file handling: names, hashing, bounded reads and safe archive extraction."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import zipfile
from pathlib import Path

from .jsonutil import sha256_text

_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ ()\-\[\]]+")
_ARCHIVE_EXTENSIONS = {".zip"}


def safe_filename(name: str, max_length: int = 180) -> str:
    """Return a display-safe basename (no directories, no control characters)."""
    base = os.path.basename(str(name or "evidence").replace("\\", "/"))
    base = _UNSAFE_NAME_RE.sub("_", base).strip(" .")
    if not base:
        base = "evidence"
    if len(base) > max_length:
        stem, suffix = os.path.splitext(base)
        base = stem[: max_length - len(suffix)] + suffix
    return base


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_within(base: Path, candidate: Path) -> Path:
    base_resolved = base.resolve()
    candidate_resolved = candidate.resolve()
    if candidate_resolved != base_resolved and base_resolved not in candidate_resolved.parents:
        raise ValueError("Path escapes the permitted storage root")
    return candidate_resolved


def safe_join(base: Path, *parts: str) -> Path:
    return ensure_within(base, base.joinpath(*parts))


def write_upload_bounded(upload_file, destination: Path, max_bytes: int) -> tuple[int, str]:
    """Stream an uploaded file to disk with a hard size cap.

    Returns (size_bytes, sha256). The destination is removed on overflow.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    total = 0
    try:
        with open(destination, "wb") as out:
            while True:
                chunk = upload_file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"File exceeds the maximum size of {max_bytes} bytes")
                digest.update(chunk)
                out.write(chunk)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    return total, digest.hexdigest()


def is_zip(path: Path) -> bool:
    return path.suffix.lower() in _ARCHIVE_EXTENSIONS and zipfile.is_zipfile(path)


def safe_extract_zip(
    archive: Path,
    destination: Path,
    allowed_extensions: set[str],
    max_total_bytes: int,
    max_entries: int = 200,
) -> list[Path]:
    """Extract supported members only, blocking traversal, bombs and symlinks."""
    destination.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    total = 0
    with zipfile.ZipFile(archive) as bundle:
        infos = bundle.infolist()
        if len(infos) > max_entries:
            raise ValueError(f"Archive contains more than {max_entries} entries")
        for info in infos:
            if info.is_dir():
                continue
            member_name = info.filename.replace("\\", "/")
            if member_name.startswith("/") or ".." in Path(member_name).parts:
                raise ValueError(f"Unsafe archive member: {info.filename}")
            suffix = Path(member_name).suffix.lower()
            if suffix not in allowed_extensions:
                continue
            # Reject symlinks (external attributes high bits)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"Symlink entries are not permitted: {info.filename}")
            target = ensure_within(destination, destination / member_name)
            total += info.file_size
            if total > max_total_bytes:
                raise ValueError("Archive exceeds the maximum extracted size")
            if info.file_size > max_total_bytes:
                raise ValueError("Archive member exceeds the maximum size")
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(info) as source, open(target, "wb") as sink:
                shutil.copyfileobj(source, sink, length=1024 * 1024)
            extracted.append(target)
    return extracted


def relative_storage_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def compute_chain_hash(previous: str | None, payload: dict) -> str:
    from .jsonutil import canonical_json

    return sha256_text((previous or "GENESIS") + "|" + canonical_json(payload))
