"""Small, content-addressed cache helpers for expensive analysis stages."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def smali_tree_fingerprint(root: str | Path, *, version: str) -> str:
    directory = Path(root)
    digest = hashlib.sha256(version.encode("utf-8"))
    files = sorted(directory.rglob("*.smali"))
    if not files:
        raise ValueError(f"No Smali files found under {directory}")
    for path in files:
        digest.update(path.relative_to(directory).as_posix().encode("utf-8"))
        digest.update(b"\\0")
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        digest.update(b"\\0")
    return digest.hexdigest()


def load_cached_value(path: str | Path, fingerprint: str) -> Any | None:
    """Load JSON cache data only when its content fingerprint matches."""
    try:
        with Path(path).open("r", encoding="utf-8") as stream:
            payload = json.load(stream)
        if not isinstance(payload, dict) or payload.get("fingerprint") != fingerprint:
            return None
        return payload.get("value")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
        return None


def save_cached_value(path: str | Path, fingerprint: str, value: Any) -> None:
    """Atomically save JSON-serializable cache data."""
    cache_path = Path(path)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=cache_path.parent,
            prefix=f".{cache_path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            json.dump(
                {"fingerprint": fingerprint, "value": value},
                stream, ensure_ascii=False, separators=(",", ":"),
            )
        temporary_path.replace(cache_path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
