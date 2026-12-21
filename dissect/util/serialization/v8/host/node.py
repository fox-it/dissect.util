from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from dissect.util.serialization.v8.constant import NODE_NESTED_ARRAY_BUFFER_FLAG, NODE_VIEW_TYPES, VIEW_FORMATS
from dissect.util.serialization.v8.exception import DeserializationError, InvalidDataError
from dissect.util.serialization.v8.object import JSArrayBufferView

if TYPE_CHECKING:
    from dissect.util.serialization.v8.v8 import ValueDeserializer


def read_node_host_object(deserializer: ValueDeserializer) -> JSArrayBufferView:
    """Read a host object of Node.js, as ``v8.DefaultDeserializer`` does.

    The default serializer of Node.js writes typed arrays, ``DataView`` and ``Buffer`` as host objects, with a copy of
    the bytes of the view instead of its ``ArrayBuffer``.

    References:
        - https://github.com/nodejs/node/blob/main/lib/v8.js
    """
    index = deserializer.read_uint32()
    nested = index & NODE_NESTED_ARRAY_BUFFER_FLAG
    index &= ~NODE_NESTED_ARRAY_BUFFER_FLAG
    if index >= len(NODE_VIEW_TYPES):
        raise DeserializationError(f"Unsupported host object of Node.js: {index}")
    name = NODE_VIEW_TYPES[index]

    if nested:
        # A view of a whole immutable ArrayBuffer, which is written as a value
        if type(data := deserializer.read()) is not bytes:
            raise InvalidDataError(f"Expected an ArrayBuffer for a {name}, but got {type(data).__name__}")
    else:
        data = deserializer.read_raw_bytes(deserializer.read_uint32())

    if (fmt := VIEW_FORMATS[name]) is not None and len(data) % (size := struct.calcsize(fmt)):
        raise InvalidDataError(f"{len(data)} bytes do not fit a {name}, of which an element is {size} bytes")
    return JSArrayBufferView(name, data, 0, len(data))
