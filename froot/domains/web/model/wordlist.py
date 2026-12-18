"""Wordlist loading shared by web enumeration modules.

Kept domain-model-side (not inside a single module) because more than one
enumeration module probes paths: ``web.enum.endpoints`` here, and the
directory enumeration that follows it. The built-in default is deliberately
tiny — it is a safe starting set, not a replacement for a real wordlist.
"""
from __future__ import annotations

from typing import Optional

DEFAULT_ENDPOINT_WORDLIST = (
    "admin",
    "login",
    "api",
    "robots.txt",
    ".git/HEAD",
    "health",
    "actuator/health",
)


def load_wordlist(path: Optional[str], default: tuple[str, ...]) -> list[str]:
    """Return ``default`` entries when ``path`` is None, else file entries.

    File lines are stripped of surrounding whitespace; blank lines and
    lines whose first non-whitespace character is ``#`` are skipped. Raises
    ``ValueError`` naming the path when it cannot be read (missing file,
    permission error, undecodable bytes).
    """
    if path is None:
        return list(default)

    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw_lines = handle.readlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"could not read wordlist '{path}': {exc}") from exc

    entries: list[str] = []
    for line in raw_lines:
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        entries.append(entry)
    return entries
