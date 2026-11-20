"""Allowlisted rule snapshots used by static client exports."""

import hashlib
from functools import cache
from pathlib import Path
from typing import NamedTuple

import yaml

RULES_DIRECTORY = Path(__file__).with_name("assets") / "rules"


class RuleSnapshot(NamedTuple):
    filename: str
    behavior: str
    format: str
    content: bytes


@cache
def rule_snapshot() -> dict[str, RuleSnapshot]:
    lock = yaml.safe_load((RULES_DIRECTORY / "sources.lock.yaml").read_bytes())
    rules = {}
    for name, source in lock["sources"].items():
        filename = f"{name}.{source['format']}"
        contents = (RULES_DIRECTORY / filename).read_bytes()
        if hashlib.sha256(contents).hexdigest() != source["sha256"]:
            raise ValueError(f"Client rule snapshot checksum mismatch: {name}")
        rules[name] = RuleSnapshot(filename, source["behavior"], source["format"], contents)
    return rules


@cache
def personal_policy():
    return yaml.safe_load((RULES_DIRECTORY.parent / "personal.yaml").read_bytes())
