from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.util.serialization.java.stream.classes import CLASSES
from dissect.util.serialization.java.stream.constant import (
    BASE_WIRE_HANDLE,
    OBJECT_TYPE_CODES,
    PRIMITIVE_FORMATS,
    SC_ENUM,
    SC_EXTERNALIZABLE,
    SC_SERIALIZABLE,
    STREAM_MAGIC,
    STREAM_VERSION,
    TC_ARRAY,
    TC_BLOCKDATA,
    TC_BLOCKDATALONG,
    TC_CLASS,
    TC_CLASSDESC,
    TC_ENDBLOCKDATA,
    TC_ENUM,
    TC_EXCEPTION,
    TC_LONGSTRING,
    TC_NULL,
    TC_OBJECT,
    TC_PROXYCLASSDESC,
    TC_REFERENCE,
    TC_RESET,
    TC_STRING,
)
from dissect.util.serialization.java.stream.exception import (
    ObjectStreamError,
    OptionalDataError,
    StreamCorruptedError,
    WriteAbortedError,
)
from dissect.util.serialization.java.stream.object import (
    BlockData,
    DataInput,
    JavaClass,
    JavaClassData,
    JavaClassDesc,
    JavaEnum,
    JavaField,
    JavaObject,
    decode_mutf8,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterator

_STREAM_HEADER = struct.pack(">HH", STREAM_MAGIC, STREAM_VERSION)

_U16 = struct.Struct(">H")
_I32 = struct.Struct(">i")
_I64 = struct.Struct(">q")
_CLASSDESC_INFO = struct.Struct(">qBH")

# Large sizes are read in parts, so a corrupt size doesn't allocate a lot of memory up front
_MAX_READ_SIZE = 1024 * 1024

# The value in the handle table of a class descriptor or enum constant that is still being read
_UNINITIALIZED = object()
# Returned by ObjectInputStream._next_item() at the end of the stream
_EOF = object()

_UNEXPECTED_TYPE_CODES = {
    TC_BLOCKDATA: "block data",
    TC_BLOCKDATALONG: "block data",
    TC_ENDBLOCKDATA: "end of block data",
    TC_RESET: "reset",
}


class ObjectInputStream(DataInput):
    """Reader of Java serialization streams, as written by ``java.io.ObjectOutputStream``.

    Like its Java counterpart, it reads objects with :meth:`read_object` and the primitive data in between objects
    with :meth:`read_int`, :meth:`read_utf` and the other ``read_*`` methods. Iterating over it reads all items that
    remain in the stream.

    Objects of classes with a converter in ``classes`` are converted to Python values, such as ``java.util.HashMap``
    to ``dict`` and ``java.lang.Integer`` to ``int``. Other objects are read as :class:`JavaObject`. Strings are read
    as ``str``, arrays as ``list`` (except ``byte[]`` as ``bytes`` and ``char[]`` as ``str``), enum constants as
    :class:`JavaEnum` and classes as :class:`JavaClass`.

    A converter receives the :class:`JavaObject` after it is read, and returns its value. Until then, references to
    the object return the :class:`JavaObject`, like ``readResolve()`` in Java. If a converter raises an exception,
    the object stays a :class:`JavaObject`.

    Streams that an application appended to a file with a new ``ObjectOutputStream`` are read as one stream.

    Example:
        .. code-block:: python

            with open("objects.ser", "rb") as fh:
                for item in ObjectInputStream(fh):
                    print(item)

    Args:
        fh: A file-like object of the stream.
        classes: Converters of objects to Python values, by class name. Defaults to :data:`CLASSES`. Use ``{}`` to
            read all objects as :class:`JavaObject`.

    Raises:
        StreamCorruptedError: If the stream doesn't start with the header of a Java serialization stream.
        EOFError: If the stream ends before the end of its header.

    References:
        - https://docs.oracle.com/en/java/javase/25/docs/specs/serialization/protocol.html
        - https://github.com/openjdk/jdk/blob/master/src/java.base/share/classes/java/io/ObjectInputStream.java
        - https://github.com/tcalmant/python-javaobj
    """

    def __init__(self, fh: BinaryIO, classes: dict[str, Callable[[JavaObject], Any]] | None = None):
        self.fh = fh
        self.classes = CLASSES if classes is None else classes

        self._handles: list[Any] = []
        # Primitive data at the top level of the stream that is not read yet
        self._block = b""
        self._block_offset = 0
        # A type code at the top level of the stream that is read, but not handled yet
        self._pushback: int | None = None

        self._parsers = {
            TC_OBJECT: self._read_new_object,
            TC_ARRAY: self._read_new_array,
            TC_ENUM: self._read_new_enum,
            TC_CLASS: self._read_new_class,
            TC_CLASSDESC: self._read_class_desc,
            TC_PROXYCLASSDESC: self._read_proxy_desc,
            TC_EXCEPTION: self._read_exception,
        }

        self._check_header(self._read(len(_STREAM_HEADER)))

    def __repr__(self) -> str:
        return f"<ObjectInputStream fh={self.fh}>"

    def __iter__(self) -> Iterator[Any]:
        """Iterate over the remaining items in the stream.

        Items are objects, primitive data as :class:`BlockData`, and :class:`WriteAbortedError` for objects that the
        writer failed to write.
        """
        while True:
            try:
                item = self._next_item()
            except WriteAbortedError as e:
                item = e
            if item is _EOF:
                return
            yield item

    def read_object(self) -> Any:
        """Read the next object.

        Raises:
            OptionalDataError: If primitive data is next.
            WriteAbortedError: If the writer failed to write the next object. The stream continues after it.
            EOFError: If the end of the stream is reached.
        """
        remaining = len(self._block) - self._block_offset
        if remaining:
            raise OptionalDataError(remaining)

        tc = self._read_top_type_code()
        if tc is None:
            raise EOFError("End of stream")
        if tc in (TC_BLOCKDATA, TC_BLOCKDATALONG):
            self._block = self._read_block(tc)
            self._block_offset = 0
            raise OptionalDataError(len(self._block))
        return self._run(self._read_value(tc))

    def read_fully(self, size: int) -> bytes:
        end = self._block_offset + size
        if end <= len(self._block):
            data = self._block[self._block_offset : end]
            self._block_offset = end
            return data

        # Primitive data can span multiple blocks
        parts = [self._block[self._block_offset :]]
        remaining = size - len(parts[0])
        self._block = b""
        self._block_offset = 0
        while remaining:
            tc = self._read_top_type_code()
            if tc not in (TC_BLOCKDATA, TC_BLOCKDATALONG):
                self._pushback = tc
                raise EOFError("End of primitive data")
            self._block = self._read_block(tc)
            self._block_offset = min(remaining, len(self._block))
            parts.append(self._block[: self._block_offset])
            remaining -= self._block_offset
        return b"".join(parts)

    def _next_item(self) -> Any:
        parts = [self._block[self._block_offset :]] if self._block_offset < len(self._block) else []
        self._block = b""
        self._block_offset = 0

        while True:
            tc = self._read_top_type_code()
            if tc in (TC_BLOCKDATA, TC_BLOCKDATALONG):
                parts.append(self._read_block(tc))
            elif parts:
                self._pushback = tc
                return BlockData(b"".join(parts))
            elif tc is None:
                return _EOF
            else:
                return self._run(self._read_value(tc))

    def _read_top_type_code(self) -> int | None:
        """Read the next type code at the top level of the stream, or ``None`` at the end of the stream.

        Handles resets, and the headers of streams that are appended to the stream.
        """
        while True:
            if self._pushback is not None:
                tc = self._pushback
                self._pushback = None
            else:
                data = self.fh.read(1)
                if not data:
                    return None
                tc = data[0]

            if tc == TC_RESET:
                self._handles.clear()
            elif tc == _STREAM_HEADER[0]:
                self._check_header(bytes([tc]) + self._read(len(_STREAM_HEADER) - 1))
                self._handles.clear()
            else:
                return tc

    def _check_header(self, header: bytes) -> None:
        if header != _STREAM_HEADER:
            raise StreamCorruptedError(f"Invalid stream header: {header.hex()}")

    @staticmethod
    def _run(parser: Generator[Any, Any, Any]) -> Any:
        """Run a parser to completion and return its result.

        Instead of calling the parser of nested content, a parser yields it, and this loop runs it and sends its
        result back. This keeps the Python stack flat, so deeply nested objects don't hit the recursion limit.
        """
        stack = [parser]
        value = None
        while True:
            try:
                child = stack[-1].send(value)
            except StopIteration as e:  # noqa: PERF203
                stack.pop()
                if not stack:
                    return e.value
                value = e.value
            else:
                stack.append(child)
                value = None

    def _new_handle(self, value: Any) -> int:
        self._handles.append(value)
        return len(self._handles) - 1

    def _read(self, size: int) -> bytes:
        data = self.fh.read(min(size, _MAX_READ_SIZE))
        if len(data) == size:
            return data

        parts = [data]
        remaining = size - len(data)
        while remaining:
            data = self.fh.read(min(remaining, _MAX_READ_SIZE))
            if not data:
                raise EOFError(f"Unexpected end of stream, {remaining} bytes are missing")
            parts.append(data)
            remaining -= len(data)
        return b"".join(parts)

    def _read_u8(self) -> int:
        data = self.fh.read(1)
        if not data:
            raise EOFError("Unexpected end of stream")
        return data[0]

    def _read_u16(self) -> int:
        return _U16.unpack(self._read(2))[0]

    def _read_i32(self) -> int:
        return _I32.unpack(self._read(4))[0]

    def _read_utf(self) -> str:
        return decode_mutf8(self._read(self._read_u16()))

    def _read_block(self, tc: int) -> bytes:
        if tc == TC_BLOCKDATA:
            return self._read(self._read_u8())

        size = self._read_i32()
        if size < 0:
            raise StreamCorruptedError(f"Block data with a negative length: {size}")
        return self._read(size)

    def _read_value(self, tc: int | None = None) -> Generator[Any, Any, Any]:
        """Read the content of type code ``tc``, or of the next type code."""
        if tc is None:
            tc = self._read_u8()

        if tc == TC_REFERENCE:
            return self._read_reference()
        if tc in (TC_STRING, TC_LONGSTRING):
            return self._read_string(tc)
        if tc == TC_NULL:
            return None
        if (parser := self._parsers.get(tc)) is not None:
            return (yield parser())

        description = _UNEXPECTED_TYPE_CODES.get(tc) or f"type code 0x{tc:02x}"
        raise StreamCorruptedError(f"Unexpected {description}")

    def _read_reference(self) -> Any:
        handle = self._read_i32() - BASE_WIRE_HANDLE
        if 0 <= handle < len(self._handles) and (value := self._handles[handle]) is not _UNINITIALIZED:
            return value
        raise StreamCorruptedError(f"Invalid handle: 0x{handle + BASE_WIRE_HANDLE:08x}")

    def _read_string(self, tc: int) -> str:
        if tc == TC_STRING:
            size = self._read_u16()
        else:
            size = _I64.unpack(self._read(8))[0]
            if size < 0:
                raise StreamCorruptedError(f"String with a negative length: {size}")

        value = decode_mutf8(self._read(size))
        self._handles.append(value)
        return value

    def _read_desc(self) -> Generator[Any, Any, JavaClassDesc | None]:
        tc = self._read_u8()
        if tc == TC_CLASSDESC:
            return (yield self._read_class_desc())
        if tc == TC_PROXYCLASSDESC:
            return (yield self._read_proxy_desc())
        if tc == TC_NULL:
            return None
        if tc == TC_REFERENCE:
            if isinstance(desc := self._read_reference(), JavaClassDesc):
                return desc
            raise StreamCorruptedError(f"Reference to {type(desc).__name__} instead of a class descriptor")
        raise StreamCorruptedError(f"Unexpected type code 0x{tc:02x} instead of a class descriptor")

    def _read_class_desc(self) -> Generator[Any, Any, JavaClassDesc]:
        handle = self._new_handle(_UNINITIALIZED)
        name = self._read_utf()
        serial_version_uid, flags, count = _CLASSDESC_INFO.unpack(self._read(_CLASSDESC_INFO.size))
        if flags & SC_SERIALIZABLE and flags & SC_EXTERNALIZABLE:
            raise StreamCorruptedError(f"Class {name} is both serializable and externalizable")
        if flags & SC_ENUM and (serial_version_uid != 0 or count != 0):
            raise StreamCorruptedError(f"Enum class {name} has a serialVersionUID or fields")

        fields = []
        for _ in range(count):
            type_code = chr(self._read_u8())
            field_name = self._read_utf()
            if type_code in PRIMITIVE_FORMATS:
                if fields and fields[-1].type_string is not None:
                    raise StreamCorruptedError(f"Class {name} has a primitive field after an object field")
                fields.append(JavaField(type_code, field_name))
            elif type_code in OBJECT_TYPE_CODES:
                fields.append(JavaField(type_code, field_name, self._read_type_string()))
            else:
                raise StreamCorruptedError(f"Field {field_name} of class {name} has an invalid type code")

        annotation = yield self._read_custom_data()
        super_class = yield from self._read_desc()

        desc = JavaClassDesc(name, serial_version_uid, flags, fields, None, annotation, super_class)
        self._handles[handle] = desc
        return desc

    def _read_type_string(self) -> str:
        tc = self._read_u8()
        if tc in (TC_STRING, TC_LONGSTRING):
            return self._read_string(tc)
        if tc == TC_REFERENCE and isinstance(value := self._read_reference(), str):
            return value
        raise StreamCorruptedError("Invalid type of a field")

    def _read_proxy_desc(self) -> Generator[Any, Any, JavaClassDesc]:
        handle = self._new_handle(_UNINITIALIZED)
        count = self._read_i32()
        if not 0 <= count <= 65535:
            raise StreamCorruptedError(f"Invalid number of interfaces of a proxy class: {count}")
        interfaces = [self._read_utf() for _ in range(count)]

        annotation = yield self._read_custom_data()
        super_class = yield from self._read_desc()

        desc = JavaClassDesc(None, 0, SC_SERIALIZABLE, [], interfaces, annotation, super_class)
        self._handles[handle] = desc
        return desc

    def _read_custom_data(self) -> Generator[Any, Any, list[Any]]:
        """Read the contents up to the next TC_ENDBLOCKDATA, as a list of :class:`BlockData` and objects."""
        items = []
        parts = []
        while True:
            tc = self._read_u8()
            if tc in (TC_BLOCKDATA, TC_BLOCKDATALONG):
                # Primitive data can span multiple blocks
                parts.append(self._read_block(tc))
                continue

            if parts:
                items.append(BlockData(b"".join(parts)))
                parts = []
            if tc == TC_ENDBLOCKDATA:
                return items
            items.append((yield from self._read_value(tc)))

    def _read_new_object(self) -> Generator[Any, Any, Any]:
        desc = yield from self._read_desc()
        if desc is None:
            raise StreamCorruptedError("Object without a class descriptor")

        obj = JavaObject(desc)
        handle = self._new_handle(obj)

        if desc.is_externalizable:
            if not desc.has_block_data:
                raise ObjectStreamError(
                    f"Unable to read the external data of class {desc.name}: it is written with protocol version 1, "
                    "so only the class itself can read it"
                )
            obj.class_data.append(JavaClassData(desc, {}, (yield self._read_custom_data())))

        else:
            for class_desc in desc._hierarchy:
                primitives = class_desc._primitive_struct
                values = dict(
                    zip(class_desc._primitive_names, primitives.unpack(self._read(primitives.size)), strict=True)
                )
                for name in class_desc._char_names:
                    values[name] = chr(values[name])

                data = JavaClassData(class_desc, values)
                obj.class_data.append(data)
                for name in class_desc._object_names:
                    values[name] = yield from self._read_value()
                if class_desc.has_write_method:
                    data.annotation = yield self._read_custom_data()

        if (converter := self.classes.get(desc.name)) is None:
            return obj

        try:
            value = converter(obj)
        except Exception:
            # The object doesn't have the serialized form that the converter expects
            return obj

        self._handles[handle] = value
        return value

    def _read_new_array(self) -> Generator[Any, Any, Any]:
        desc = yield from self._read_desc()
        name = desc.name if desc is not None else None
        if not name or len(name) < 2 or name[0] != "[":
            raise StreamCorruptedError(f"Array of an invalid class: {name}")

        length = self._read_i32()
        if length < 0:
            raise StreamCorruptedError(f"Array {name} with a negative length: {length}")

        element_type = name[1]
        result: Any
        if element_type in OBJECT_TYPE_CODES:
            result = []
            self._handles.append(result)
            for _ in range(length):
                result.append((yield from self._read_value()))
            return result

        if element_type == "B":
            result = self._read(length)
        elif element_type == "C":
            result = self._read(length * 2).decode("utf-16-be", "surrogatepass")
        elif element_type in PRIMITIVE_FORMATS:
            elements = struct.Struct(f">{length}{PRIMITIVE_FORMATS[element_type]}")
            result = list(elements.unpack(self._read(elements.size)))
        else:
            raise StreamCorruptedError(f"Array of an invalid class: {name}")

        self._handles.append(result)
        return result

    def _read_new_enum(self) -> Generator[Any, Any, JavaEnum]:
        desc = yield from self._read_desc()
        if desc is None or not desc.is_enum:
            raise StreamCorruptedError(f"Enum constant of a class that is not an enum: {desc}")

        handle = self._new_handle(_UNINITIALIZED)
        tc = self._read_u8()
        if tc not in (TC_STRING, TC_LONGSTRING):
            raise StreamCorruptedError(f"Enum constant of {desc.name} without a name")

        value = JavaEnum(desc, self._read_string(tc))
        self._handles[handle] = value
        return value

    def _read_new_class(self) -> Generator[Any, Any, JavaClass]:
        desc = yield from self._read_desc()
        if desc is None:
            raise StreamCorruptedError("Class without a class descriptor")

        value = JavaClass(desc)
        self._handles.append(value)
        return value

    def _read_exception(self) -> Generator[Any, Any, Any]:
        # The writer resets the stream before and after it writes the exception
        self._handles.clear()
        tc = self._read_u8()
        if tc != TC_OBJECT:
            raise StreamCorruptedError(f"Unexpected type code 0x{tc:02x} instead of an exception")
        exception = yield self._read_new_object()
        self._handles.clear()
        raise WriteAbortedError(exception)
