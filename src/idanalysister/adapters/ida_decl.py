"""Copy supported IDA local types into bounded, IDA-independent declarations."""

from __future__ import annotations

from idanalysister.typespec.data import MAX_BYTES, MAX_DEPTH, MAX_ELEMENTS, DataType


def named_type(name: str, word: int) -> DataType | None:
    """Read without importing a C declaration into the IDB or retaining any SWIG objects."""
    import ida_typeinf as ti

    if type(name) is not str or not name or len(name) > 512 or "\x00" in name or word not in (4, 8):
        return None
    root = ti.tinfo_t()
    if not root.get_named_type(None, name):
        return None
    remaining = MAX_ELEMENTS

    def convert(t, depth: int) -> DataType:
        nonlocal remaining
        remaining -= 1
        if depth > MAX_DEPTH or remaining < 0:
            raise ValueError("recursive or oversized declaration")
        size = t.get_size()
        if not 0 < size <= MAX_BYTES:
            raise ValueError("incomplete or oversized declaration")
        if t.is_enum():
            items = ti.enum_type_data_t()
            if size > 8 or not t.get_enum_details(items) or len(items) > remaining:
                raise ValueError("unsupported enum")
            remaining -= len(items)
            flags = t.is_bitmask_enum()
            signed = t.is_signed() and not flags
            labels = {}
            modulus = 1 << (size * 8)
            for item in items:
                key = item.value % modulus
                if signed and key >= modulus // 2:
                    key -= modulus
                # Keep the first spelling of an alias in declaration order.
                labels.setdefault(key, item.name)
            return DataType.flags(size, labels) if flags else DataType.enum(size, labels, signed=signed)
        if t.is_integral():
            return DataType.integer(size, signed=t.is_signed())
        if t.is_floating():
            return DataType.floating(size)
        if t.is_ptr() and size == word:
            return DataType.pointer(convert(t.get_pointed_object(), depth + 1))
        if t.is_array():
            element, count = t.get_array_element(), t.get_array_nelems()
            if element.get_size() * count != size:
                raise ValueError("unsupported array stride")
            return DataType.array(convert(element, depth + 1), count)
        if t.is_struct():
            members = ti.udt_type_data_t()
            if not t.get_udt_details(members) or len(members) > remaining:
                raise ValueError("unsupported structure")
            fields = {}
            previous_end = 0
            for member in members:
                # IDA member sizes and offsets are in bits. Never round a
                # bitfield, overlap or flexible array into a scalar location.
                end = member.offset + member.size
                if (
                    member.offset < previous_end
                    or member.offset % 8
                    or end > 8 * size
                    or member.size != 8 * member.type.get_size()
                    or member.type.is_bitfield()
                    or not member.name
                    or member.name in fields
                ):
                    raise ValueError("unsupported structure field")
                fields[member.name] = member.offset // 8, convert(member.type, depth + 1)
                previous_end = end
            return DataType.struct(fields, size)
        raise ValueError("unsupported local type")

    try:
        return convert(root, 0)
    except (TypeError, ValueError, OverflowError):
        return None
