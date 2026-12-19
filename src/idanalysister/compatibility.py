"""A read-only capability check for an already open IDA database."""

from __future__ import annotations

import importlib
import re
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class CompatibilityReport:
    """Observed capabilities, without file names, user names or license details."""

    python_version: str
    ida_version: str | None
    processor: str | None
    bits: int | None
    ui_available: bool
    hexrays_available: bool | None
    issues: tuple[str, ...]

    @property
    def compatible(self) -> bool:
        """Whether instruction-level analysis has the required runtime and API surface."""
        return not self.issues


def _module(name: str):
    try:
        return importlib.import_module(name)
    except Exception:
        return None


def _call(module, name: str):
    try:
        return getattr(module, name)()
    except Exception:
        return None


def _supports(module, names: tuple[str, ...]) -> bool:
    try:
        return all(callable(getattr(module, name, None)) for name in names)
    except Exception:
        return False


_REQUIRED = {
    "ida_ua": ("decode_insn", "insn_t"),
    "ida_bytes": ("get_full_flags", "prev_head", "get_byte", "is_loaded"),
    "ida_funcs": ("get_func",),
    "ida_frame": ("get_spd",),
    "ida_gdl": ("FlowChart",),
    "ida_idp": ("get_reg_name", "str2reg"),
    "ida_typeinf": ("tinfo_t", "func_type_data_t"),
    "ida_nalt": ("get_tinfo",),
    "idautils": ("XrefsTo",),
}


def check_compatibility(*, probe_hexrays: bool = False) -> CompatibilityReport:
    """Check the current IDA session on its main thread. Never opens a database.

    Standalone Python can still use the offline APIs. Hex-Rays initialization
    requires explicit opt-in. Neither optional capability affects compatible.
    """
    if type(probe_hexrays) is not bool:
        raise ValueError("probe_hexrays must be a boolean")
    python = ".".join(map(str, sys.version_info[:3]))
    issues = []
    if sys.version_info[:2] < (3, 13):
        issues.append("unsupported_python")
    kernel = _module("ida_kernwin")
    if kernel is None:
        return CompatibilityReport(python, None, None, None, False, None, (*issues, "ida_unavailable"))
    version = _call(kernel, "get_kernel_version")
    match = re.match(r"^(\d{1,3})\.(\d{1,3})\b", version, re.ASCII) if type(version) is str else None
    if not match or tuple(map(int, match.groups())) < (9, 3):
        issues.append("unsupported_ida")
    ida = _module("ida_ida")
    name = _call(ida, "inf_get_procname")
    processor = name if type(name) is str and re.fullmatch(r"[a-zA-Z0-9_+-]{1,32}", name) else None
    bits = 64 if _call(ida, "inf_is_64bit") else 32 if _call(ida, "inf_is_32bit_exactly") else None
    arm64 = (processor or "").lower() in ("arm", "aarch64") and bits == 64
    if processor != "metapc" and not arm64:
        issues.append("unsupported_processor")
    if arm64 and _call(ida, "inf_is_be"):
        issues.append("unsupported_endianness")
    if bits is None:
        issues.append("unsupported_bitness")
    alternatives = {
        "ida_funcs": ("get_func_start", "func_entry_info_t", "get_func_entry_info"),
        "ida_frame": ("get_func_spd",),
        "ida_gdl": ("qflow_chart_ea_t",),
    }
    pointers = _supports(_module("ida_funcs"), ("get_func",))
    for module, names in _REQUIRED.items():
        sdk = _module(module)
        legacy = (pointers or module not in ("ida_frame", "ida_gdl")) and _supports(sdk, names)
        if not legacy and not (module in alternatives and _supports(sdk, alternatives[module])):
            issues.append("missing_api:" + module)
    ui = bool(_call(kernel, "is_idaq")) and _supports(
        kernel, ("Form", "Choose", "UI_Hooks", "register_action", "register_timer")
    )
    decompiler = None
    if probe_hexrays and not issues:
        from idanalysister.adapters.hexrays_backend import available

        decompiler = available()
    return CompatibilityReport(
        python, match[0] if match else None, processor, bits, ui, decompiler, tuple(issues)
    )
