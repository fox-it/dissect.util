from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from dissect.util.serialization.v8.constant import VIEW_FORMATS


class JSOddball(Enum):
    """JavaScript values that have no Python equivalent."""

    UNDEFINED = "undefined"
    HOLE = "hole"
    """A missing element of an array"""

    def __repr__(self) -> str:
        return "Undefined" if self is JSOddball.UNDEFINED else "Hole"

    def __bool__(self) -> bool:
        return False


Undefined = JSOddball.UNDEFINED
Hole = JSOddball.HOLE


class JSArray(list):
    """A JavaScript array, with its missing elements as :data:`Hole`.

    Args:
        elements: The elements of the array.
        properties: The other properties of the array, by name.
    """

    def __init__(self, elements: Any = (), properties: dict[str, Any] | None = None):
        super().__init__(elements)
        self.properties = {} if properties is None else properties

    def __repr__(self) -> str:
        if self.properties:
            return f"JSArray({list.__repr__(self)}, properties={self.properties!r})"
        return f"JSArray({list.__repr__(self)})"


class JSSparseArray(dict):
    """A sparse JavaScript array, with its elements by index.

    V8 serializes an array this way if most of its elements are missing, such as ``a = []; a[1000000] = 1``.

    Args:
        length: The length of the array.
        elements: The elements of the array, by index.
        properties: The other properties of the array, by name.
    """

    def __init__(self, length: int, elements: Any = (), properties: dict[str, Any] | None = None):
        super().__init__(elements)
        self.length = length
        self.properties = {} if properties is None else properties

    def __repr__(self) -> str:
        properties = f", properties={self.properties!r}" if self.properties else ""
        return f"JSSparseArray({self.length}, {dict.__repr__(self)}{properties})"

    def tolist(self) -> list[Any]:
        """Return the elements as a list, with missing elements as :data:`Hole`."""
        result = [Hole] * self.length
        for index, value in self.items():
            result[index] = value
        return result


class JSMap(list):
    """A JavaScript ``Map``, as a list of ``(key, value)`` tuples in insertion order.

    A ``dict`` can't hold every ``Map``: keys can be objects, which aren't hashable, and keys like ``1`` and ``true``
    are different in JavaScript but equal in Python. Use ``dict(value)`` to convert a ``Map`` with hashable keys.
    """

    def __repr__(self) -> str:
        return f"JSMap({list.__repr__(self)})"

    def get(self, key: Any, default: Any = None) -> Any:
        """Return the value of ``key``, comparing keys like JavaScript does, or ``default`` if there is none."""
        for item_key, value in self:
            if _same_value_zero(item_key, key):
                return value
        return default


class JSSet(list):
    """A JavaScript ``Set``, as a list in insertion order.

    A ``set`` can't hold every ``Set``, for the same reasons as :class:`JSMap`.
    """

    def __repr__(self) -> str:
        return f"JSSet({list.__repr__(self)})"


def _same_value_zero(a: Any, b: Any) -> bool:
    # Objects are only equal to themselves, primitives are compared by value
    if a is b:
        return True
    if type(a) is bool or type(b) is bool:
        return False
    if type(a) in (int, float) and type(b) in (int, float):
        return a == b or (a != a and b != b)  # NaN is equal to NaN
    return type(a) is str and type(b) is str and a == b


@dataclass
class JSRegExp:
    """A JavaScript regular expression.

    Args:
        source: The pattern.
        flags: The flags, such as ``"gi"``.
    """

    source: str
    flags: str = ""

    def __str__(self) -> str:
        return f"/{self.source}/{self.flags}"


@dataclass(eq=False)
class JSError:
    """A JavaScript ``Error``.

    Args:
        name: The type of the error, such as ``"TypeError"``.
        message: The message, or ``None`` if the error has none.
        stack: The stack trace, or ``None`` if the error has none.
        cause: The cause, or :data:`Undefined` if the error has none.
    """

    name: str = "Error"
    message: str | None = None
    stack: str | None = None
    cause: Any = Undefined


@dataclass
class JSArrayBufferView:
    """A typed array, such as a ``Uint8Array``, or a ``DataView`` of an ``ArrayBuffer``.

    The elements are in the byte order of the computer that serialized the data, which is little-endian on every
    platform that V8 supports.

    Args:
        type: The type, such as ``"Uint8Array"``.
        buffer: The content of the whole ``ArrayBuffer``.
        byte_offset: The offset of the view in the ``ArrayBuffer``.
        byte_length: The size of the view in bytes, ``0`` for a length-tracking view.
        length_tracking: Whether the view grows and shrinks with a resizable ``ArrayBuffer``: it covers the
            ``ArrayBuffer`` from ``byte_offset`` to the end, in whole elements.
        backed_by_rab: Whether the ``ArrayBuffer`` is resizable.
    """

    type: str
    buffer: bytes = field(repr=False)
    byte_offset: int = 0
    byte_length: int = 0
    length_tracking: bool = False
    backed_by_rab: bool = False

    def __bytes__(self) -> bytes:
        return self.data

    @property
    def data(self) -> bytes:
        """The bytes of the view."""
        if not self.length_tracking:
            return self.buffer[self.byte_offset : self.byte_offset + self.byte_length]

        size = max(len(self.buffer) - self.byte_offset, 0)
        return self.buffer[self.byte_offset : self.byte_offset + size - size % self._element_size]

    @property
    def _element_size(self) -> int:
        return struct.calcsize(VIEW_FORMATS.get(self.type, "B"))

    def tolist(self) -> list[int | float]:
        """Return the elements of a typed array.

        Raises:
            TypeError: If the view is a ``DataView``, which has no type of element.
        """
        if (fmt := VIEW_FORMATS.get(self.type)) is None:
            raise TypeError(f"A {self.type} has no type of element")
        data = self.data
        return list(struct.unpack(f"<{len(data) // struct.calcsize(fmt)}{fmt}", data))
