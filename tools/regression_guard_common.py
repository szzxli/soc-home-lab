"""Shared paths and file reading for the regression guard checks."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "07-kev-hunting/kev-manifest.json"


def read_required(root: Path, rel: str, problems: list[str]) -> str | None:
    path = root / rel
    if not path.is_file():
        problems.append(f"{rel}: required file is missing")
        return None
    return path.read_text(encoding="utf-8")
