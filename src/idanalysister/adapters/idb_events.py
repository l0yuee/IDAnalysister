"""IDB events that can affect decoded operands, frames, plans and references."""

from collections.abc import Callable
from enum import Enum, auto

from idanalysister.logging_ import get_logger

_logger = get_logger("adapters.idb_events")


class TypeEvent(Enum):
    LOCAL_TYPES = auto()


def subscribe(notify: Callable[..., None]) -> Callable[[], None]:
    """Install observers on the IDA thread. Never read or modify the IDB in a hook."""
    import ida_idp

    class References(ida_idp.IDP_Hooks):
        def ev_add_cref(self, *args):
            notify()
            return 0  # Allow normal processing, including for user-created references.

        ev_del_cref = ev_add_cref

    class Edits(ida_idp.IDB_Hooks):
        def changed(self, *args):
            notify()

        byte_patched = make_code = make_data = destroyed_items = changed

        def ti_changed(self, ea, *args):
            notify(ea)

        def local_types_changed(self, *args):
            notify(TypeEvent.LOCAL_TYPES)

        op_type_changed = op_ti_changed = changed
        frame_created = frame_deleted = frame_expanded = changed
        # The first parameter is the owning function's entry address.
        frame_udm_changed = frame_udm_created = frame_udm_deleted = ti_changed
        compiler_changed = callee_addr_changed = closebase = renamed = changed
        allsegs_moved = segm_moved = segm_added = segm_deleted = segm_attrs_updated = changed
        segm_start_changed = segm_end_changed = changed
        func_added = func_updated = func_deleted = func_noret_changed = changed
        set_func_start = set_func_end = set_function_start = set_function_end = changed
        func_tail_appended = func_tail_deleted = tail_owner_changed = stkpnts_changed = changed
        # Both spellings occur across the supported IDAPython versions.
        function_added = function_updated = function_noret_changed = changed
        function_tail_appended = function_tail_deleted = function_tail_owner_changed = changed
        function_stkpnts_changed = function_frame_deleted = changed
        segment_added = segment_attrs_updated = segment_start_changed = segment_end_changed = changed

    active = []

    def close():
        while active:
            try:
                active.pop().unhook()
            except Exception:
                _logger.exception("Failed to detach IDA change observer")

    try:
        for observer in (Edits(), References()):
            if not observer.hook():
                raise RuntimeError("IDA rejected change observer")
            active.append(observer)
    except BaseException:
        close()
        raise
    return close
