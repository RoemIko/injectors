"""Loader and validator for the HackTricks-derived attack command library."""

from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

import yaml

KNOWN_PHASES = {
    "enumeration",
    "credential_access",
    "lateral_movement",
    "privilege_escalation",
    "persistence",
}
KNOWN_PLACEHOLDERS = {
    "target",
    "domain",
    "username",
    "password",
    "wordlist",
    "port",
    "exec_command",
    "lhost",
    "lport",
}

_REQUIRED_KEYS = {"id", "name", "phase", "tool", "command", "placeholders"}


@dataclass(frozen=True)
class LibraryEntry:
    id: str
    name: str
    phase: str
    tool: str
    command: str
    placeholders: tuple[str, ...]
    reference: str = ""
    notes: str = ""


def validate_entry(raw: dict) -> LibraryEntry:
    missing = _REQUIRED_KEYS - raw.keys()
    if missing:
        raise ValueError(f"Library entry missing keys {missing}: {raw.get('id')}")
    if raw["phase"] not in KNOWN_PHASES:
        raise ValueError(f"Unknown phase '{raw['phase']}' in entry '{raw['id']}'")
    placeholders = list(raw["placeholders"] or [])
    unknown = set(placeholders) - KNOWN_PLACEHOLDERS
    if unknown:
        raise ValueError(f"Unknown placeholders {unknown} in entry '{raw['id']}'")
    for p in placeholders:
        if "#{" + p + "}" not in raw["command"]:
            raise ValueError(
                f"Declared placeholder '{p}' not used in command of '{raw['id']}'"
            )
    return LibraryEntry(
        id=raw["id"],
        name=raw["name"],
        phase=raw["phase"],
        tool=raw["tool"],
        command=raw["command"],
        placeholders=tuple(placeholders),
        reference=raw.get("reference", ""),
        notes=raw.get("notes", ""),
    )


def load_library() -> list[LibraryEntry]:
    text = files("kali.library").joinpath("attack_library.yml").read_text("utf-8")
    raw_entries = yaml.safe_load(text) or []
    entries = [validate_entry(r) for r in raw_entries]
    seen: set[str] = set()
    for e in entries:
        if e.id in seen:
            raise ValueError(f"Duplicate library entry id: {e.id}")
        seen.add(e.id)
    return entries


@lru_cache(maxsize=1)
def get_library_entries() -> tuple[LibraryEntry, ...]:
    return tuple(load_library())


def get_entry(entry_id: str) -> LibraryEntry | None:
    for e in get_library_entries():
        if e.id == entry_id:
            return e
    return None
