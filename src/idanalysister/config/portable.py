"""Declarative v2 settings, separate from legacy single-target configuration."""
from __future__ import annotations

import json

from idanalysister.conventions.templates import BUILTIN_TEMPLATES
from idanalysister.extensions import ExtensionRegistry

CONFIG_VERSION = 2
ARCHITECTURES = ("auto", "x86", "x86_64", "aarch64")


def check_architecture(target: str | None, convention) -> None:
    if target in (None, "auto", "unknown") or type(convention) is not str or convention not in BUILTIN_TEMPLATES:
        return
    if (target == "aarch64") != (convention == "aapcs64"):
        raise ValueError("incompatible architecture and convention")
    width = BUILTIN_TEMPLATES[convention].stack_arg_size
    if width != (4 if target == "x86" else 8):
        raise ValueError("calling convention width does not match the architecture")


def unwrap_config(document: dict, *, architecture: str | None = None):
    if type(document) is not dict:
        raise ValueError("expected a configuration dictionary")
    if "schema_version" not in document and document.get("type") != "AnalysisConfig":
        return document
    if type(document.get("schema_version")) is not int:
        raise ValueError("invalid configuration version")
    if document["schema_version"] == 1 and "type" not in document:
        return {k: v for k, v in document.items() if k != "schema_version"}
    if (document.get("type") != "AnalysisConfig" or document["schema_version"] != CONFIG_VERSION
            or set(document) != {"type", "schema_version", "architecture", "query"}):
        raise ValueError("unsupported configuration format")
    target = document["architecture"]
    if target not in ARCHITECTURES or (architecture is not None and target not in ("auto", architecture)):
        raise ValueError("configuration targets a different architecture")
    query = document["query"]
    if type(query) is not dict or query.keys() - {"convention", "num_args", "arg_types"}:
        raise ValueError("unexpected query fields")
    check_architecture(architecture if target == "auto" else target, query.get("convention"))
    return query


def migrate_config(config: dict, *, architecture: str = "auto", extensions: ExtensionRegistry | None = None) -> dict:
    """Copy and validate data using only built-ins or an explicitly installed registry."""
    from idanalysister.api.reading import _object
    from idanalysister.config.schema import build_from_config

    if architecture not in ARCHITECTURES:
        raise ValueError("invalid architecture")
    if type(config) is dict and config.get("type") == "AnalysisConfig" and architecture == "auto":
        architecture = config.get("architecture")
    raw = unwrap_config(config, architecture=None if architecture == "auto" else architecture)
    try:
        query = json.loads(json.dumps(raw, ensure_ascii=False, allow_nan=False), object_pairs_hook=_object)
    except (TypeError, RecursionError) as exc:
        raise ValueError("settings must contain only JSON data") from exc
    document = dict(type="AnalysisConfig", schema_version=CONFIG_VERSION, architecture=architecture, query=query)
    unwrap_config(document)
    build_from_config(document, extensions=extensions if extensions is not None else ExtensionRegistry())
    return document
