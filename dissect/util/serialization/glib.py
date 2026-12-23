from __future__ import annotations

import struct
from functools import lru_cache
from typing import TYPE_CHECKING, Any, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Iterator

_MAX_DEPTH = 128
"""The same limit as GLib (G_VARIANT_MAX_RECURSION_DEPTH), for type strings as well as values"""

_FORMATS = {
    "b": "?",
    "y": "B",
    "n": "h",
    "q": "H",
    "i": "i",
    "u": "I",
    "x": "q",
    "t": "Q",
    "h": "i",
    "d": "d",
}
"""The numeric types, with their format for the struct module"""


class GVariant:
    """A serialized ``GVariant`` of GLib, as used by dconf, Flatpak, OSTree and libsecret, among others.

    The serialized data doesn't contain its own type, so the type string must be known.

    Example:
        >>> GVariant("(si)", b"foo\\x00\\xff\\xff\\xff\\xff\\x04").unpack()
        ('foo', -1)

    Args:
        type_string: The type string of the value, such as ``a{sv}``.
        data: The serialized data of the value.
        endian: The byte order of the numbers in the value, ``<`` or ``>``.

    Raises:
        ValueError: If the type string is invalid.

    References:
        - https://gitlab.gnome.org/GNOME/glib/-/blob/2.90.1/docs/reference/glib/gvariant-specification-1.0.rst
        - https://gitlab.gnome.org/GNOME/glib/-/blob/2.90.1/glib/gvariant-serialiser.c
    """

    def __init__(self, type_string: str, data: bytes, *, endian: str = "<"):
        self.type_string = type_string
        self.data = data
        self.endian = endian

        self._type = _parse_type(type_string)

    def __repr__(self) -> str:
        return f"<GVariant type_string={self.type_string!r} size={len(self.data)}>"

    def unpack(self) -> Any:
        """Convert the value to native Python values.

        Tuples and dictionary entries become a ``tuple``, arrays a ``list``, dictionaries (``a{..}``) a ``dict`` and
        byte arrays (``ay``) ``bytes``. A maybe becomes ``None`` or its value, and a variant the value that it contains.

        GLib reads invalid data as a default value, such as an empty string. Here it raises an error instead.

        Raises:
            ValueError: If the data is not a valid value of the type.
        """
        return self._unpack(self._type, self.data)

    def _unpack(self, type_: _Type, buf: bytes, depth: int = 0) -> Any:
        if depth >= _MAX_DEPTH:
            raise ValueError(f"GVariant is nested deeper than {_MAX_DEPTH} levels")

        if type_.size is not None and len(buf) != type_.size:
            raise ValueError(f"Invalid size of GVariant type {type_.code!r}: {len(buf)}, expected {type_.size}")

        if type_.code in _FORMATS:
            return struct.unpack(f"{self.endian}{_FORMATS[type_.code]}", buf)[0]

        if type_.code in ("s", "o", "g"):
            value, terminator, remaining = buf.partition(b"\x00")
            if not terminator or remaining:
                raise ValueError(f"Invalid GVariant string: {buf!r}")
            return value.decode(errors="surrogateescape")

        if type_.code == "v":
            value, separator, type_string = buf.rpartition(b"\x00")
            if not separator:
                raise ValueError(f"GVariant variant without a type string: {buf!r}")
            return self._unpack(_parse_type(type_string.decode(errors="surrogateescape")), value, depth + 1)

        if type_.code in ("(", "{"):
            return tuple(self._unpack(child, member, depth + 1) for child, member in _iter_members(type_, buf))

        child = type_.children[0]
        if type_.code == "m":
            if not buf:
                return None
            # Values without a fixed size are followed by a zero byte, as they can be empty themselves
            return self._unpack(child, buf[:-1] if child.size is None else buf, depth + 1)

        if child.code == "y":
            return buf

        elements = (self._unpack(child, element, depth + 1) for element in _iter_elements(child, buf))
        return dict(elements) if child.code == "{" else list(elements)


class _Type(NamedTuple):
    """A parsed type string.

    Args:
        code: The first character of the type string.
        alignment: The alignment of values of this type inside a container.
        size: The size of values of this type, or ``None`` if it's not fixed.
        children: The types of the members of a tuple or dictionary entry, or of the elements of an array or maybe.
    """

    code: str
    alignment: int
    size: int | None = None
    children: tuple[_Type, ...] = ()


@lru_cache(1024)
def _parse_type(type_string: str) -> _Type:
    type_, end = _read_type(type_string, 0)
    if end != len(type_string):
        raise ValueError(f"Invalid GVariant type string: {type_string!r}")
    return type_


def _read_type(type_string: str, offset: int, depth: int = 0) -> tuple[_Type, int]:
    """Read a single type from a type string, and return it with the offset after it."""
    if depth >= _MAX_DEPTH:
        raise ValueError(f"GVariant type string is nested deeper than {_MAX_DEPTH} levels")

    code = type_string[offset : offset + 1]
    offset += 1

    if code in _FORMATS:
        size = struct.calcsize(f"={_FORMATS[code]}")
        return _Type(code, size, size), offset

    if code in ("s", "o", "g"):
        return _Type(code, 1), offset

    if code == "v":
        # A variant can contain any type, so it has the largest alignment
        return _Type(code, 8), offset

    if code in ("a", "m"):
        child, offset = _read_type(type_string, offset, depth + 1)
        return _Type(code, child.alignment, None, (child,)), offset

    if code in ("(", "{"):
        children = []
        while type_string[offset : offset + 1] != (")" if code == "(" else "}"):
            child, offset = _read_type(type_string, offset, depth + 1)
            children.append(child)

        # A dictionary entry has a key of a basic type, and a value
        if code == "(" or (len(children) == 2 and children[0].code not in "vam({"):
            alignment = max((child.alignment for child in children), default=1)
            return _Type(code, alignment, _get_size(children, alignment), tuple(children)), offset + 1

    raise ValueError(f"Invalid GVariant type string: {type_string!r}")


def _get_size(members: list[_Type], alignment: int) -> int | None:
    """Return the size of a tuple, or ``None`` if it's not fixed."""
    size = 0
    for member in members:
        if member.size is None:
            return None
        size = _align(size, member.alignment) + member.size

    # An empty tuple is a single zero byte
    return _align(size, alignment) or 1


def _iter_members(type_: _Type, buf: bytes) -> Iterator[tuple[_Type, bytes]]:
    """Iterate over the types and data of the members of a tuple."""
    # The end offsets of members without a fixed size are at the end of the data, in reverse order
    offset_size = _get_offset_size(buf)
    data_end = len(buf)
    end = 0

    for i, member in enumerate(type_.children, start=1):
        start = _align(end, member.alignment)
        if member.size is not None:
            end = start + member.size
        elif i == len(type_.children):
            end = data_end
        else:
            data_end -= offset_size
            end = int.from_bytes(buf[data_end : data_end + offset_size], "little")

        if not start <= end <= data_end:
            raise ValueError("Invalid framing offset in GVariant tuple")
        yield member, buf[start:end]


def _iter_elements(type_: _Type, buf: bytes) -> Iterator[bytes]:
    """Iterate over the data of the elements of an array."""
    if type_.size is not None:
        if len(buf) % type_.size:
            raise ValueError(f"Invalid size of GVariant array: {len(buf)}, expected a multiple of {type_.size}")

        for start in range(0, len(buf), type_.size):
            yield buf[start : start + type_.size]

    elif buf:
        # The end offsets of all elements are at the end of the data, so the last one is also where these offsets start
        offset_size = _get_offset_size(buf)
        data_end = int.from_bytes(buf[-offset_size:], "little")
        if data_end >= len(buf) or (len(buf) - data_end) % offset_size:
            raise ValueError("Invalid framing offsets in GVariant array")

        end = 0
        for offset in range(data_end, len(buf), offset_size):
            start = _align(end, type_.alignment)
            end = int.from_bytes(buf[offset : offset + offset_size], "little")
            if not start <= end <= data_end:
                raise ValueError("Invalid framing offset in GVariant array")
            yield buf[start:end]


def _get_offset_size(buf: bytes) -> int:
    """Return the size of the framing offsets in a container, the smallest one that fits the size of the container."""
    return next(size for size in (0, 1, 2, 4, 8) if len(buf) < 1 << size * 8)


def _align(offset: int, alignment: int) -> int:
    return -(-offset // alignment) * alignment
