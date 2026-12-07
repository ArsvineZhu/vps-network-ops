"""Load and refresh the same pinned rules used during profile and release generation."""

import hashlib
import re
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import yaml

from .files import object_fields
from .hop_routing import RULE_GROUPS, SHADOWROCKET_GROUPS

MIHOMO_LOCK = "sources.lock.yaml"
SHADOWROCKET_LOCK = "shadowrocket.lock.yaml"
MAX_RULE_BYTES = 16 * 1024 * 1024
type SourceFormat = Literal["native", "dlc"]
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]+")


@dataclass(frozen=True)
class RuleSource:
    file: str
    url: str
    sha256: str
    source_format: SourceFormat = field(default="native", kw_only=True)

    @property
    def input_file(self) -> str:
        if self.source_format == "dlc":
            return f"{PurePosixPath(urlsplit(self.url).path).name}.dlc"
        return self.file


@dataclass(frozen=True)
class MihomoRuleSource(RuleSource):
    behavior: str
    format: str


@dataclass
class Catalog:
    mihomo: dict[str, MihomoRuleSource]
    shadowrocket: dict[str, RuleSource]

    def read(self, directory: Traversable) -> dict[str, bytes]:
        return {
            f"public/rules/{record.file}": published(
                directory.joinpath(record.input_file).read_bytes(), record
            )
            for record in self.records
        }

    @property
    def records(self) -> tuple[RuleSource, ...]:
        return (*self.mihomo.values(), *self.shadowrocket.values())

    @property
    def inputs(self) -> tuple[RuleSource, ...]:
        files: dict[str, RuleSource] = {}
        for record in self.records:
            prior = files.setdefault(record.input_file, record)
            if (prior.url, prior.sha256) != (record.url, record.sha256):
                raise ValueError(f"conflicting rule input: {record.input_file}")
        return tuple(files.values())


def bundled() -> Traversable:
    return files("vps_ops").joinpath("assets", "rules")


def upstream(entry: Mapping[str, object], name: str) -> tuple[str, str]:
    url, digest = entry.get("url"), entry.get("sha256")
    if not isinstance(url, str) or not isinstance(digest, str):
        raise ValueError(f"rule {name} needs a URL and SHA-256 digest")
    return url, digest


def source_format(entry: Mapping[str, object], name: str) -> SourceFormat:
    value = entry.get("source-format", "native")
    if value == "native":
        return "native"
    if value == "dlc":
        return "dlc"
    raise ValueError(f"invalid source format for {name}")


def catalog(mihomo_lock: bytes, shadowrocket_lock: bytes) -> Catalog:
    lock = object_fields(yaml.safe_load(mihomo_lock), "Mihomo rule lock")
    source = object_fields(lock.get("sources"), "Mihomo rule sources")
    native = object_fields(yaml.safe_load(shadowrocket_lock), "Shadowrocket rule lock")
    mihomo: dict[str, MihomoRuleSource] = {}
    for name in dict.fromkeys(name for group in RULE_GROUPS.values() for name in group):
        if name not in source:
            raise ValueError(f"rule lock is missing Mihomo rule {name}")
        entry = object_fields(source[name], f"Mihomo rule {name}")
        format, behavior = entry.get("format"), entry.get("behavior")
        if not isinstance(format, str) or format not in {"yaml", "text", "mrs"}:
            raise ValueError(f"invalid format for Mihomo rule {name}")
        if not isinstance(behavior, str) or behavior not in {"domain", "ipcidr", "classical"}:
            raise ValueError(f"invalid behavior for Mihomo rule {name}")
        url, digest = upstream(entry, name)
        encoding = source_format(entry, name)
        if encoding == "dlc" and (behavior, format) != ("classical", "text"):
            raise ValueError(f"DLC rule {name} needs classical text output")
        mihomo[name] = MihomoRuleSource(
            f"{name}.{format}", url, digest, behavior, format, source_format=encoding
        )
    shadowrocket: dict[str, RuleSource] = {}
    for name in dict.fromkeys(name for group in SHADOWROCKET_GROUPS.values() for name in group):
        if name not in native:
            raise ValueError(f"rule lock is missing Shadowrocket rule {name}")
        entry = object_fields(native[name], f"Shadowrocket rule {name}")
        filename = entry.get("file")
        if not isinstance(filename, str) or not re.fullmatch(r"sr-[a-zA-Z0-9_-]+\.list", filename):
            raise ValueError(f"invalid filename for Shadowrocket rule {name}")
        url, digest = upstream(entry, name)
        shadowrocket[name] = RuleSource(
            filename, url, digest, source_format=source_format(entry, name)
        )
    result = Catalog(mihomo, shadowrocket)
    if len({entry.file for entry in result.records}) != len(result.records):
        raise ValueError("rule snapshot contains duplicate filenames")
    _ = result.inputs
    return result


def local_catalog(directory: Traversable) -> Catalog:
    return catalog(
        directory.joinpath(MIHOMO_LOCK).read_bytes(),
        directory.joinpath(SHADOWROCKET_LOCK).read_bytes(),
    )


def verified(payload: bytes, record: RuleSource) -> bytes:
    if hashlib.sha256(payload).hexdigest() != record.sha256:
        raise ValueError(f"rule digest mismatch: {record.file}")
    return payload


def published(payload: bytes, record: RuleSource) -> bytes:
    data = verified(payload, record)
    if record.source_format == "native":
        return data
    rules: dict[str, None] = {}
    for line in data.decode("utf-8-sig").splitlines():
        fields = line.split("#", 1)[0].split()
        if not fields or {"@ads", "@telemetry"}.intersection(fields[1:]):
            continue
        entry = fields[0]
        tag, sep, name = entry.partition(":")
        if not sep:
            tag, name = "domain", entry
        if tag not in {"domain", "full"} or not HOST.fullmatch(name):
            raise ValueError(f"unsupported DLC entry for {record.file}")
        kind = "DOMAIN" if tag == "full" else "DOMAIN-SUFFIX"
        rules[f"{kind},{name}"] = None
    if not rules:
        raise ValueError(f"empty DLC rule list: {record.file}")
    return ("\n".join(rules) + "\n").encode()


def download(record: RuleSource) -> tuple[str, bytes]:
    filename, url = record.input_file, record.url
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc != "raw.githubusercontent.com"
        or parsed.query
        or parsed.fragment
        or not re.fullmatch(r"/[^/]+/[^/]+/[a-f0-9]{40}/.+", parsed.path)
    ):
        raise ValueError(f"rule {filename} needs a commit-pinned GitHub raw URL")
    request = Request(url, headers={"User-Agent": "VPS-OPS rule refresh"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=15) as response:
                if response.geturl() != url:
                    raise ValueError(f"unexpected redirect for rule {filename}")
                content = response.read(MAX_RULE_BYTES + 1)
            break
        except (URLError, TimeoutError) as error:
            if attempt == 2 or (isinstance(error, HTTPError) and 400 <= error.code < 500):
                raise RuntimeError(f"could not download rule {filename}: {error}") from error
    else:
        raise RuntimeError(f"could not download rule {filename}")
    if not 0 < len(content) <= MAX_RULE_BYTES:
        raise ValueError(f"invalid content size for rule {filename}")
    return filename, verified(content, record)


def refresh(mihomo_lock: Path | None, shadowrocket_lock: Path | None) -> dict[str, bytes]:
    directory = bundled()
    m = (mihomo_lock or directory.joinpath(MIHOMO_LOCK)).read_bytes()
    s = (shadowrocket_lock or directory.joinpath(SHADOWROCKET_LOCK)).read_bytes()
    sources = catalog(m, s)
    with ThreadPoolExecutor(max_workers=4) as pool:
        payload = dict(pool.map(download, sources.inputs))
    return payload | {MIHOMO_LOCK: m, SHADOWROCKET_LOCK: s}
