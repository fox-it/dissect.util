from __future__ import annotations

import io
import struct
from types import GeneratorType
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.util.compression import snappy
from dissect.util.serialization.v8.constant import (
    ARRAY_BUFFER_VIEW_TYPES,
    BLINK_MIN_ENVELOPE_VERSION,
    BLINK_MIN_TRAILER_VERSION,
    ERROR_CAUSE,
    ERROR_END,
    ERROR_MESSAGE,
    ERROR_PROTOTYPES,
    ERROR_STACK,
    IDB_COMPRESSED_WITH_SNAPPY,
    IDB_REPLACE_WITH_BLOB,
    IDB_WRAPPED_VERSION,
    LATEST_VERSION,
    REGEXP_FLAGS,
    TAG_ARRAY_BUFFER,
    TAG_ARRAY_BUFFER_VIEW,
    TAG_BEGIN_DENSE_JS_ARRAY,
    TAG_BEGIN_JS_MAP,
    TAG_BEGIN_JS_OBJECT,
    TAG_BEGIN_JS_SET,
    TAG_BEGIN_SPARSE_JS_ARRAY,
    TAG_BIGINT,
    TAG_BIGINT_OBJECT,
    TAG_DATE,
    TAG_DOUBLE,
    TAG_END_DENSE_JS_ARRAY,
    TAG_END_JS_MAP,
    TAG_END_JS_OBJECT,
    TAG_END_JS_SET,
    TAG_END_SPARSE_JS_ARRAY,
    TAG_ERROR,
    TAG_FALSE,
    TAG_FALSE_OBJECT,
    TAG_HOST_OBJECT,
    TAG_IMMUTABLE_ARRAY_BUFFER,
    TAG_INT32,
    TAG_NULL,
    TAG_NUMBER_OBJECT,
    TAG_OBJECT_REFERENCE,
    TAG_ONE_BYTE_STRING,
    TAG_PADDING,
    TAG_REGEXP,
    TAG_RESIZABLE_ARRAY_BUFFER,
    TAG_SHARED_OBJECT,
    TAG_STRING_OBJECT,
    TAG_THE_HOLE,
    TAG_TRAILER_OFFSET,
    TAG_TRUE,
    TAG_TRUE_OBJECT,
    TAG_TWO_BYTE_STRING,
    TAG_UINT32,
    TAG_UNDEFINED,
    TAG_UTF8_STRING,
    TAG_VERIFY_OBJECT_COUNT,
    TAG_VERSION,
    TRANSFER_TAGS,
    VIEW_FLAG_BACKED_BY_RAB,
    VIEW_FLAG_LENGTH_TRACKING,
)
from dissect.util.serialization.v8.exception import DeserializationError, InvalidDataError
from dissect.util.serialization.v8.host import read_blink_host_object, read_node_host_object
from dissect.util.serialization.v8.object import (
    Hole,
    JSArray,
    JSArrayBufferView,
    JSError,
    JSMap,
    JSRegExp,
    JSSet,
    JSSparseArray,
    Undefined,
)
from dissect.util.stream import RangeStream
from dissect.util.ts import from_unix_ms

if TYPE_CHECKING:
    from collections.abc import Callable, Generator
    from datetime import datetime

_DOUBLE = struct.Struct("<d")
_UINT32_MAX = 0xFFFFFFFF
# The largest index of an array element, larger integers are names of properties
_MAX_ARRAY_INDEX = _UINT32_MAX - 1
# The value in the object table of an object that is still being read
_PENDING = object()


class ValueDeserializer:
    """Deserializer of JavaScript values that V8 serialized, as written by ``v8::ValueSerializer``.

    Reads the data of ``v8.serialize()`` of Node.js and of the structured clones of Chromium, such as the values of
    IndexedDB and the state of the history. Values are read as Python values where nothing is lost:

    ============================== ==============================================================================
    JavaScript                     Python
    ============================== ==============================================================================
    ``null``, ``true``, string     ``None``, ``True``, ``str``
    number, BigInt                 ``int`` or ``float``, ``int``
    ``Boolean``, ``Number``, etc.  the primitive value: ``new Number(1)`` is read as ``1``
    ``undefined``                  :data:`Undefined`
    ``Object``                     ``dict``, with ``str`` keys
    ``Array``                      :class:`JSArray`, with missing elements as :data:`Hole`
    sparse ``Array``               :class:`JSSparseArray`
    ``Date``                       aware ``datetime`` in UTC, or the ``float`` of milliseconds if it is out of
                                   the range of ``datetime`` or invalid (``NaN``)
    ``RegExp``                     :class:`JSRegExp`
    ``Map``, ``Set``               :class:`JSMap`, :class:`JSSet`
    ``ArrayBuffer``                ``bytes``
    typed array, ``DataView``      :class:`JSArrayBufferView`
    ``Error``                      :class:`JSError`
    ============================== ==============================================================================

    Objects of Blink, such as ``File`` and ``CryptoKey``, and the typed arrays of Node.js are host objects, of which
    V8 leaves the format to the application. Data with the header of Blink, or written by older versions of Chromium,
    is read with :func:`read_blink_host_object`, other data with :func:`read_node_host_object`. Pass ``host_object``
    to read the host objects of another application.

    The data can be a value of IndexedDB of Chromium, including the values that IndexedDB compressed with Snappy.
    IndexedDB stores the key of a value in front of it, and the version of the value in the LevelDB backend.

    Example:
        .. code-block:: python

            value = ValueDeserializer(data).read()

    The data is read from the current position of ``fh`` when it is needed, so ``fh`` must stay open and must be
    seekable.

    Args:
        fh: A file-like object or bytes of the data.
        host_object: A function that reads a host object, as ``v8::ValueDeserializer::Delegate::ReadHostObject()``
            does. It receives the deserializer, with which it reads the data of the object.

    Raises:
        DeserializationError: If the version of the data is not supported, or the data is stored in a Blob.
        InvalidDataError: If the header is malformed.

    References:
        - https://github.com/v8/v8/blob/main/src/objects/value-serializer.cc
        - https://github.com/chromium/chromium/blob/main/third_party/blink/renderer/bindings/core/v8/serialization/v8_script_value_deserializer.cc
        - https://github.com/chromium/chromium/blob/main/third_party/blink/renderer/modules/indexeddb/idb_value_wrapping.cc
        - https://h4l.github.io/v8serialize/en/latest/explanation/v8_serialization_format.html
    """

    def __init__(self, fh: bytes | BinaryIO, host_object: Callable[[ValueDeserializer], Any] | None = None):
        if isinstance(fh, bytes):
            fh = io.BytesIO(fh)
        elif not hasattr(fh, "read"):
            raise ValueError("Unexpected value for argument 'fh'")

        # The data from the current position to the end, or to the trailer of Blink
        offset = fh.tell()
        self.fh = RangeStream(fh, offset, fh.seek(0, io.SEEK_END) - offset)

        self.version = 0
        """The version of the V8 format, or 0 if the data has no header."""

        self.blink_version: int | None = None
        """The version of the header of Blink, or ``None`` if the data has none."""

        self._objects: list[Any] = []
        # Version 13 of V8 wrote the flags of an ArrayBuffer view, while only version 14 and later read them
        self._version_13_broken = False

        self._unwrap()
        self._read_header()
        if host_object is None:
            # Data without a header of Blink is written by Node.js, or by Chromium before version 13 of V8
            host_object = read_blink_host_object if self.blink_version is not None or self.version < 13 else None
        self._host_object = host_object or read_node_host_object

        self._parsers: dict[int, Callable[[], Any]] = {
            TAG_UNDEFINED: lambda: Undefined,
            TAG_NULL: lambda: None,
            TAG_TRUE: lambda: True,
            TAG_FALSE: lambda: False,
            TAG_INT32: self._read_int32,
            TAG_UINT32: self.read_uint32,
            TAG_DOUBLE: self.read_double,
            TAG_BIGINT: self._read_bigint,
            TAG_UTF8_STRING: self._read_utf8_string,
            TAG_ONE_BYTE_STRING: self._read_one_byte_string,
            TAG_TWO_BYTE_STRING: self._read_two_byte_string,
            TAG_OBJECT_REFERENCE: self._read_object_reference,
            TAG_BEGIN_JS_OBJECT: self._read_js_object,
            TAG_BEGIN_SPARSE_JS_ARRAY: self._read_sparse_js_array,
            TAG_BEGIN_DENSE_JS_ARRAY: self._read_dense_js_array,
            TAG_DATE: self._read_date,
            TAG_TRUE_OBJECT: lambda: self._add(True),
            TAG_FALSE_OBJECT: lambda: self._add(False),
            TAG_NUMBER_OBJECT: lambda: self._add(self.read_double()),
            TAG_BIGINT_OBJECT: lambda: self._add_after(self._read_bigint),
            TAG_STRING_OBJECT: lambda: self._add_after(self._read_string),
            TAG_REGEXP: self._read_regexp,
            TAG_BEGIN_JS_MAP: self._read_js_map,
            TAG_BEGIN_JS_SET: self._read_js_set,
            TAG_ARRAY_BUFFER: self._read_array_buffer,
            TAG_IMMUTABLE_ARRAY_BUFFER: self._read_array_buffer,
            TAG_RESIZABLE_ARRAY_BUFFER: lambda: self._read_array_buffer(resizable=True),
            TAG_ERROR: self._read_error,
            TAG_HOST_OBJECT: lambda: self._add_after(lambda: self._host_object(self)),
        }

    def __repr__(self) -> str:
        return f"<ValueDeserializer version={self.version} blink_version={self.blink_version}>"

    def read(self) -> Any:
        """Read the next value.

        Raises:
            DeserializationError: If the value can't be read, such as a transferred ``ArrayBuffer``.
            InvalidDataError: If the data is malformed.
            EOFError: If there is no more value.
        """
        if self._peek_tag() is None:
            raise EOFError("No more values")

        pos = self.fh.tell()
        count = len(self._objects)
        try:
            return self._run(self._read_value())
        except DeserializationError:
            if self.version != 13 or self._version_13_broken:
                raise

        # Version 13 data with the flags of version 14, written by a bug in V8 (https://crbug.com/1284506)
        self._version_13_broken = True
        self.fh.seek(pos)
        del self._objects[count:]
        return self._run(self._read_value())

    def read_uint32(self) -> int:
        """Read an unsigned 32-bit integer, for :meth:`read` and the readers of host objects."""
        return self._read_varint(32)

    def read_uint64(self) -> int:
        """Read an unsigned 64-bit integer, for :meth:`read` and the readers of host objects."""
        return self._read_varint(64)

    def read_double(self) -> float:
        """Read a double, for :meth:`read` and the readers of host objects."""
        return _DOUBLE.unpack(self.read_raw_bytes(8))[0]

    def read_raw_bytes(self, size: int) -> bytes:
        """Read ``size`` bytes, for :meth:`read` and the readers of host objects."""
        if size > (available := self.fh.size - self.fh.tell()):
            raise InvalidDataError(f"Unexpected end of data, {size - available} bytes are missing")
        return self.fh.read(size)

    def read_utf8_string(self) -> str:
        """Read a UTF-8 string with a length in front of it, for the readers of host objects."""
        return self.read_raw_bytes(self.read_uint32()).decode("utf-8", "replace")

    def _unwrap(self) -> None:
        """Read the data of a value that IndexedDB of Chromium stored in another form."""
        header = self.fh.read(3)
        if len(header) == 3 and header[:2] == bytes([TAG_VERSION, IDB_WRAPPED_VERSION]):
            if header[2] == IDB_COMPRESSED_WITH_SNAPPY:
                data = snappy.decompress(self.fh)
                self.fh = RangeStream(io.BytesIO(data), 0, len(data))
                return
            if header[2] == IDB_REPLACE_WITH_BLOB:
                raise DeserializationError("The value is stored in a Blob of IndexedDB")
        self.fh.seek(0)

    def _read_header(self) -> None:
        if self._peek_byte() != TAG_VERSION:
            return

        self.fh.seek(1)
        version = self.read_uint32()
        if version >= BLINK_MIN_ENVELOPE_VERSION:
            # The header of Blink is followed by the header of V8
            start = self.fh.tell()
            trailer = None
            if version >= BLINK_MIN_TRAILER_VERSION and self._peek_byte() == TAG_TRAILER_OFFSET:
                trailer = struct.unpack(">QI", self.read_raw_bytes(13)[1:])
            if self._peek_byte() == TAG_VERSION:
                self.blink_version = version
                self.fh.seek(1, io.SEEK_CUR)
                version = self.read_uint32()
                if trailer and trailer[0]:
                    # The trailer lists the interfaces that the value uses, so it's not part of a value
                    pos = self.fh.tell()
                    self.fh = RangeStream(self.fh, 0, min(trailer[0], self.fh.size))
                    self.fh.seek(pos)
            else:
                self.fh.seek(start)

        if version > LATEST_VERSION:
            raise DeserializationError(f"Unsupported version: {version}")
        self.version = version

    @staticmethod
    def _run(value: Any) -> Any:
        """Return a value, or run a parser of a value to completion and return its result.

        Instead of reading a nested value, a parser yields the parser of it, and this loop runs that parser and sends
        its result back. This keeps the Python stack flat, so deeply nested values don't hit the recursion limit.
        """
        stack = []
        while True:
            if type(value) is GeneratorType:
                stack.append(value)
                value = None
            elif not stack:
                return value

            try:
                value = stack[-1].send(value)
            except StopIteration as e:
                stack.pop()
                value = e.value

    def _read_value(self, tag: int | None = None) -> Any:
        """Read the value of ``tag``, or of the next tag.

        Returns the value, or a generator of the value if it contains other values, for :meth:`_run`.
        """
        if tag is None:
            tag = self._read_tag()
        while tag == TAG_VERIFY_OBJECT_COUNT:
            # The number of objects, which is not used anymore
            self.read_uint32()
            tag = self._read_tag()

        if (parser := self._parsers.get(tag)) is not None:
            value = parser()
        elif tag not in TRANSFER_TAGS or (tag == TAG_SHARED_OBJECT and self.version < 15):
            if self.version >= 13:
                raise InvalidDataError(f"Unknown tag: 0x{tag:02x}")
            # Before there was a tag for host objects, unknown tags were the tags of host objects
            self.fh.seek(-1, io.SEEK_CUR)
            value = self._add_after(lambda: self._host_object(self))
        else:
            raise DeserializationError(f"Unable to read a {TRANSFER_TAGS[tag]}: its content is not part of the data")

        if type(value) is bytes and self._peek_tag() == TAG_ARRAY_BUFFER_VIEW:
            # A view is written after its ArrayBuffer
            self._read_tag()
            value = self._read_array_buffer_view(value)
        return value

    def _read_nested(self, tag: int | None = None) -> Generator[Any, Any, Any]:
        """Read the value of ``tag``, or of the next tag, from a parser of a value that contains it."""
        value = self._read_value(tag)
        if type(value) is GeneratorType:
            value = yield value
        return value

    def _read_byte(self) -> int:
        if not (byte := self.fh.read(1)):
            raise InvalidDataError("Unexpected end of data")
        return byte[0]

    def _peek_byte(self) -> int | None:
        if not (byte := self.fh.read(1)):
            return None
        self.fh.seek(-1, io.SEEK_CUR)
        return byte[0]

    def _read_tag(self) -> int:
        while (tag := self._read_byte()) == TAG_PADDING:
            pass
        return tag

    def _peek_tag(self) -> int | None:
        """Return the next tag without reading it, after skipping padding, or ``None`` at the end of the data."""
        while (tag := self._peek_byte()) == TAG_PADDING:
            self._read_byte()
        return tag

    def _read_varint(self, bits: int) -> int:
        """Read an unsigned integer as a varint, discarding the bits that don't fit in ``bits``, like V8 does."""
        result = 0
        for shift in range(0, bits, 7):
            if not (byte := self.fh.read(1)):
                raise InvalidDataError("Unexpected end of data in a varint")
            byte = byte[0]
            result |= (byte & 0x7F) << shift
            if byte < 0x80:
                break
        return result & ((1 << bits) - 1)

    def _add(self, value: Any) -> Any:
        """Add a value to the table of objects, so later references to it return the same value."""
        self._objects.append(value)
        return value

    def _add_after(self, parser: Callable[[], Any]) -> Any:
        """Add a value that ``parser`` reads, with the place in the table of objects of before it is read."""
        index = len(self._objects)
        self._objects.append(_PENDING)
        value = self._objects[index] = parser()
        return value

    def _read_int32(self) -> int:
        value = self.read_uint32()
        return (value >> 1) ^ -(value & 1)

    def _read_bigint(self) -> int:
        bitfield = self.read_uint32()
        size = bitfield >> 1
        if bitfield & 1 and not size:
            raise InvalidDataError("Negative BigInt without digits")
        value = int.from_bytes(self.read_raw_bytes(size), "little")
        return -value if bitfield & 1 else value

    def _read_utf8_string(self) -> str:
        return self.read_utf8_string()

    def _read_one_byte_string(self) -> str:
        return self.read_raw_bytes(self.read_uint32()).decode("latin-1")

    def _read_two_byte_string(self) -> str:
        size = self.read_uint32()
        if size % 2:
            raise InvalidDataError(f"Two-byte string with an odd length: {size}")
        return self.read_raw_bytes(size).decode("utf-16-le", "surrogatepass")

    def _read_string(self) -> str:
        """Read a string with its tag, or a UTF-8 string before version 12."""
        if self.version < 12:
            return self.read_utf8_string()
        tag = self._read_tag()
        if tag == TAG_ONE_BYTE_STRING:
            return self._read_one_byte_string()
        if tag == TAG_TWO_BYTE_STRING:
            return self._read_two_byte_string()
        if tag == TAG_UTF8_STRING:
            return self.read_utf8_string()
        raise InvalidDataError(f"Expected a string, but got tag 0x{tag:02x}")

    def _read_object_reference(self) -> Any:
        index = self.read_uint32()
        if index >= len(self._objects) or (value := self._objects[index]) is _PENDING:
            raise InvalidDataError(f"Invalid object reference: {index}")
        return value

    def _read_properties(self, container: Any, end_tag: int) -> Generator[Any, Any, int]:
        """Read the properties of an object or array up to ``end_tag``, and return their number."""
        count = 0
        while (tag := self._read_tag()) != end_tag:
            key = self._read_value(tag)
            if type(key) not in (str, int, float):
                raise InvalidDataError(f"Invalid type of a property key: {type(key).__name__}")
            value = yield from self._read_nested()
            _set_property(container, key, value)
            count += 1
        return count

    def _read_js_object(self) -> Generator[Any, Any, dict[str, Any]]:
        obj = self._add({})
        count = yield from self._read_properties(obj, TAG_END_JS_OBJECT)
        expected = self.read_uint32()
        if count != expected:
            raise InvalidDataError(f"Object has {count} properties, but its end tag says {expected}")
        return obj

    def _read_sparse_js_array(self) -> Generator[Any, Any, JSSparseArray]:
        length = self.read_uint32()
        array = self._add(JSSparseArray(length))
        count = yield from self._read_properties(array, TAG_END_SPARSE_JS_ARRAY)
        self._check_end_of_array(count, length)
        return array

    def _read_dense_js_array(self) -> Generator[Any, Any, JSArray]:
        length = self.read_uint32()
        # Each element takes at least one byte
        if length > self.fh.size - self.fh.tell():
            raise InvalidDataError(f"Array length {length} exceeds the size of the data")

        array = self._add(JSArray([Hole] * length))
        for index in range(length):
            tag = self._read_tag()
            if tag == TAG_THE_HOLE:
                continue
            value = yield from self._read_nested(tag)
            # Before version 11, undefined was also used for missing elements
            if value is Undefined and self.version < 11:
                continue
            array[index] = value

        count = yield from self._read_properties(array, TAG_END_DENSE_JS_ARRAY)
        self._check_end_of_array(count, length)
        return array

    def _check_end_of_array(self, count: int, length: int) -> None:
        expected_count = self.read_uint32()
        expected_length = self.read_uint32()
        if count != expected_count or length != expected_length:
            raise InvalidDataError(
                f"Array has {count} properties and length {length}, but its end tag says {expected_count} and "
                f"{expected_length}"
            )

    def _read_date(self) -> datetime | float:
        value = self.read_double()
        try:
            result = from_unix_ms(value)
        except (OverflowError, ValueError):
            # An invalid date (NaN), or a date outside of the range of datetime
            result = value
        return self._add(result)

    def _read_regexp(self) -> JSRegExp:
        index = len(self._objects)
        self._objects.append(_PENDING)
        source = self._read_string()
        raw_flags = self.read_uint32()
        if raw_flags >> len(REGEXP_FLAGS):
            raise InvalidDataError(f"Invalid flags of a RegExp: 0x{raw_flags:x}")
        flags = "".join(sorted(letter for bit, letter in REGEXP_FLAGS if raw_flags & bit))
        value = self._objects[index] = JSRegExp(source, flags)
        return value

    def _read_js_map(self) -> Generator[Any, Any, JSMap]:
        result = self._add(JSMap())
        while (tag := self._read_tag()) != TAG_END_JS_MAP:
            key = yield from self._read_nested(tag)
            value = yield from self._read_nested()
            result.append((key, value))

        expected = self.read_uint32()
        if expected != 2 * len(result):
            raise InvalidDataError(f"Map has {len(result)} entries, but its end tag says {expected} keys and values")
        return result

    def _read_js_set(self) -> Generator[Any, Any, JSSet]:
        result = self._add(JSSet())
        while (tag := self._read_tag()) != TAG_END_JS_SET:
            result.append((yield from self._read_nested(tag)))

        expected = self.read_uint32()
        if expected != len(result):
            raise InvalidDataError(f"Set has {len(result)} items, but its end tag says {expected}")
        return result

    def _read_array_buffer(self, resizable: bool = False) -> bytes:
        size = self.read_uint64()
        if resizable and self.read_uint64() < size:
            raise InvalidDataError("Resizable ArrayBuffer is larger than its maximum size")
        return self._add(self.read_raw_bytes(size))

    def _read_array_buffer_view(self, buffer: bytes) -> JSArrayBufferView:
        tag = self._read_varint(8)
        byte_offset = self.read_uint64()
        byte_length = self.read_uint64()
        if byte_offset > len(buffer) or byte_length > len(buffer) - byte_offset:
            raise InvalidDataError(f"View of {byte_length} bytes at offset {byte_offset} exceeds its ArrayBuffer")

        flags = self.read_uint32() if self.version >= 14 or self._version_13_broken else 0

        if (view_type := ARRAY_BUFFER_VIEW_TYPES.get(tag)) is None:
            raise InvalidDataError(f"Unknown type of an ArrayBuffer view: 0x{tag:02x}")
        name, fmt = view_type
        size = struct.calcsize(fmt) if fmt else 1
        if byte_offset % size or byte_length % size:
            raise InvalidDataError(f"{name} with an offset or length that is not a multiple of {size}")

        return self._add(
            JSArrayBufferView(
                name,
                buffer,
                byte_offset,
                byte_length,
                bool(flags & VIEW_FLAG_LENGTH_TRACKING),
                bool(flags & VIEW_FLAG_BACKED_BY_RAB),
            )
        )

    def _read_error(self) -> Generator[Any, Any, JSError]:
        error = JSError()
        index = len(self._objects)
        self._objects.append(_PENDING)

        while (tag := self._read_varint(8)) != ERROR_END:
            if tag in ERROR_PROTOTYPES:
                error.name = ERROR_PROTOTYPES[tag]
            elif tag == ERROR_MESSAGE:
                error.message = self._read_string()
            elif tag == ERROR_STACK:
                error.stack = self._read_string()
            elif tag == ERROR_CAUSE:
                # The error is in the table of objects before its cause, which can refer to it
                self._objects[index] = error
                error.cause = yield from self._read_nested()
            else:
                raise InvalidDataError(f"Unknown tag of an Error: 0x{tag:02x}")

        self._objects[index] = error
        return error


def _set_property(container: Any, key: str | float, value: Any) -> None:
    """Set the property ``key`` of an object or array, as V8 does."""
    if type(container) is dict:
        name = _property_name(key)
        if name in container:
            raise InvalidDataError(f"Duplicate property: {name!r}")
        container[name] = value
        return

    index = _array_index(key)
    if type(container) is JSArray and index is not None and index < len(container):
        if container[index] is not Hole:
            raise InvalidDataError(f"Duplicate element: {index}")
        container[index] = value
    elif type(container) is JSSparseArray and index is not None:
        if index in container:
            raise InvalidDataError(f"Duplicate element: {index}")
        container[index] = value
    else:
        name = _property_name(key)
        if name in container.properties or name == "length":
            raise InvalidDataError(f"Duplicate property: {name!r}")
        container.properties[name] = value


def _property_name(key: str | float) -> str:
    """Return the name of a property, as JavaScript converts a number to a string."""
    if type(key) is str:
        return key
    if type(key) is float and float.is_integer(key):
        key = int(key)
    return str(key)


def _array_index(key: str | float) -> int | None:
    """Return the array index that ``key`` is, or ``None`` if it is the name of another property."""
    if type(key) is str:
        if not (key.isascii() and key.isdigit()) or (key != "0" and key[0] == "0"):
            return None
        key = int(key)
    elif type(key) is float:
        if not float.is_integer(key):
            return None
        key = int(key)
    return key if 0 <= key <= _MAX_ARRAY_INDEX else None
