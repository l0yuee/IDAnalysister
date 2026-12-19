"""ABI properties shared by the front end and engines.

Legacy ports may only expose bitness. An explicit architecture takes
precedence, so a 64-bit Arm database cannot silently get an x86 ABI.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort


def architecture_name(port: IdaPort) -> str:
    architecture = getattr(port, "architecture", None)
    if architecture is not None:
        return architecture()
    return "x86_64" if port.pointer_size() == 8 else "x86"


def stack_return_size(port: IdaPort) -> int:
    """Bytes below the argument area occupied by a CALL return address."""
    return 0 if architecture_name(port) == "aarch64" else port.pointer_size()
