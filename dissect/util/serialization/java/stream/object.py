from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from dissect.util.serialization.java.stream.constant import (
    OBJECT_TYPE_CODES,
    PRIMITIVE_FORMATS,
    SC_BLOCK_DATA,
    SC_ENUM,
    SC_EXTERNALIZABLE,
    SC_SERIALIZABLE,
    SC_WRITE_METHOD,
)
from dissect.util.serialization.java.stream.exception import OptionalDataError, StreamCorruptedError

if TYPE_CHECKING:
    from collections.abc import Iterator

_I8 = struct.Struct(">b")
_I16 = struct.Struct(">h")
_U16 = struct.Struct(">H")
_I32 = struct.Struct(">i")
_I64 = struct.Struct(">q")
_F32 = struct.Struct(">f")
_F64 = struct.Struct(">d")


def decode_mutf8(data: bytes) -> str:
    """Decode modified UTF-8, the encoding of strings in Java serialization streams.

    Modified UTF-8 is UTF-8, except that the null character is encoded in two bytes (``C0 80``), and that
    supplementary characters are encoded as a surrogate pair, of three bytes per surrogate.
    """
    if data.isascii():
        return data.decode("ascii")

    # Python decodes 4-byte sequences, which modified UTF-8 doesn't have
    if max(data) >= 0xF0:
        raise StreamCorruptedError("Invalid modified UTF-8: 4-byte sequence")

    try:
        value = data.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass")
    except UnicodeDecodeError as e:
        raise StreamCorruptedError(f"Invalid modified UTF-8 at offset {e.start}: {e.reason}") from e

    if b"\xed" in data:
        # The string may contain surrogates: join surrogate pairs into supplementary characters
        value = value.encode("utf-16-be", "surrogatepass").decode("utf-16-be", "surrogatepass")
    return value


@dataclass(frozen=True)
class JavaField:
    """A serializable field of a class (``java.io.ObjectStreamField``).

    Attributes:
        type_code: The type code of the field: ``B``, ``C``, ``D``, ``F``, ``I``, ``J``, ``S`` or ``Z`` for the
            primitive types, ``L`` for objects and ``[`` for arrays.
        name: The name of the field.
        type_string: The JVM type descriptor of an object or array field, such as ``Ljava/lang/String;``, or
            ``None`` for a primitive field.
    """

    type_code: str
    name: str
    type_string: str | None = None


class JavaClassDesc:
    """A class descriptor (``java.io.ObjectStreamClass``), which describes the serialized form of a class.

    Attributes:
        name: The name of the class, or ``None`` for a proxy class.
        serial_version_uid: The ``serialVersionUID`` of the class.
        flags: The ``SC_*`` flags of the class.
        fields: The serializable fields of the class.
        interfaces: The names of the interfaces of a proxy class, or ``None`` if this is not a proxy class.
        annotation: The data that the writer wrote with the class (``annotateClass()``), such as the codebase that
            RMI writes, as a list of :class:`BlockData` and objects.
        super_class: The descriptor of the serializable super class, if any.
    """

    def __init__(
        self,
        name: str | None,
        serial_version_uid: int,
        flags: int,
        fields: list[JavaField],
        interfaces: list[str] | None,
        annotation: list[Any],
        super_class: JavaClassDesc | None,
    ):
        self.name = name
        self.serial_version_uid = serial_version_uid
        self.flags = flags
        self.fields = fields
        self.interfaces = interfaces
        self.annotation = annotation
        self.super_class = super_class

        # Information to read the class data of objects of this class
        primitive_fields = [field for field in fields if field.type_code in PRIMITIVE_FORMATS]
        self._primitive_struct = struct.Struct(
            ">" + "".join(PRIMITIVE_FORMATS[field.type_code] for field in primitive_fields)
        )
        self._primitive_names = [field.name for field in primitive_fields]
        self._char_names = [field.name for field in primitive_fields if field.type_code == "C"]
        self._object_names = [field.name for field in fields if field.type_code in OBJECT_TYPE_CODES]
        self._hierarchy = (*super_class._hierarchy, self) if super_class is not None else (self,)

    def __repr__(self) -> str:
        return f"<JavaClassDesc {_describe_class(self)}>"

    @property
    def is_proxy(self) -> bool:
        return self.interfaces is not None

    @property
    def is_enum(self) -> bool:
        return bool(self.flags & SC_ENUM)

    @property
    def is_serializable(self) -> bool:
        return bool(self.flags & (SC_SERIALIZABLE | SC_EXTERNALIZABLE))

    @property
    def is_externalizable(self) -> bool:
        return bool(self.flags & SC_EXTERNALIZABLE)

    @property
    def has_write_method(self) -> bool:
        """Whether objects of the class have custom data, from a ``writeObject()`` method."""
        return bool(self.flags & SC_WRITE_METHOD)

    @property
    def has_block_data(self) -> bool:
        """Whether the external data of objects of this class is written as block data."""
        return bool(self.flags & SC_BLOCK_DATA)

    def hierarchy(self) -> list[JavaClassDesc]:
        """Return the descriptors of the serializable super classes of this class and of this class, topmost first."""
        return list(self._hierarchy)


def _describe_class(desc: JavaClassDesc) -> str:
    if desc.name is None:
        return f"Proxy({', '.join(desc.interfaces or ())})"
    return desc.name


class JavaClassData:
    """The data of an object for one class of its class hierarchy.

    Attributes:
        classdesc: The descriptor of the class.
        values: The values of the serializable fields of the class, by field name.
        annotation: The custom data that the ``writeObject()`` or ``writeExternal()`` method of the class wrote, as a
            list of :class:`BlockData` and objects, or ``None`` if the class has no such method.
    """

    __slots__ = ("annotation", "classdesc", "values")

    def __init__(self, classdesc: JavaClassDesc, values: dict[str, Any], annotation: list[Any] | None = None):
        self.classdesc = classdesc
        self.values = values
        self.annotation = annotation

    def __repr__(self) -> str:
        return f"<JavaClassData {_describe_class(self.classdesc)}>"


class JavaObject:
    """An object that isn't converted to a Python value.

    Field values can be read as ``obj["name"]`` or ``obj.name``, unless the name of the field is also the name of an
    attribute of this class. If classes of the object have a field with the same name, these return the value of the
    field of the most derived class. Use :meth:`get_class_data` to read the fields of a specific class.

    Attributes:
        classdesc: The descriptor of the class of the object.
        class_data: The data of the object for each class of its class hierarchy, topmost first. Externalizable
            objects only have class data for their own class, with the external data as annotation.
    """

    __slots__ = ("class_data", "classdesc")

    def __init__(self, classdesc: JavaClassDesc, class_data: list[JavaClassData] | None = None):
        self.classdesc = classdesc
        self.class_data = [] if class_data is None else class_data

    def __repr__(self) -> str:
        return f"<JavaObject {_describe_class(self.classdesc)}>"

    def __getitem__(self, name: str) -> Any:
        for data in reversed(self.class_data):
            if name in data.values:
                return data.values[name]
        raise KeyError(name)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") or name in JavaObject.__slots__:
            raise AttributeError(name)
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"{self!r} has no field {name!r}") from None

    def __contains__(self, name: object) -> bool:
        return any(name in data.values for data in self.class_data)

    def __iter__(self) -> Iterator[str]:
        return iter(self.keys())

    @property
    def class_name(self) -> str | None:
        """The name of the class of the object, or ``None`` for an object of a proxy class."""
        return self.classdesc.name

    def keys(self) -> list[str]:
        return list(dict.fromkeys(name for data in self.class_data for name in data.values))

    def items(self) -> list[tuple[str, Any]]:
        return [(name, self[name]) for name in self.keys()]

    def get(self, name: str, default: Any = None) -> Any:
        try:
            return self[name]
        except KeyError:
            return default

    def get_class_data(self, class_name: str | None = None) -> JavaClassData:
        """Return the data of the object for the class ``class_name``, by default its own class.

        Raises:
            KeyError: If the class isn't in the class hierarchy of the object.
        """
        for data in self.class_data:
            if class_name is None:
                if data.classdesc is self.classdesc:
                    return data
            elif data.classdesc.name == class_name:
                return data
        raise KeyError(class_name)

    def custom_data(self, class_name: str | None = None) -> CustomDataReader:
        """Return a reader of the custom data of the class ``class_name``, by default its own class.

        Raises:
            KeyError: If the class isn't in the class hierarchy of the object.
        """
        return CustomDataReader(self.get_class_data(class_name).annotation or [])


class JavaEnum:
    """An enum constant.

    Enum constants are equal if their class name and name are equal.
    """

    __slots__ = ("classdesc", "name")

    def __init__(self, classdesc: JavaClassDesc, name: str):
        self.classdesc = classdesc
        self.name = name

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, JavaEnum):
            return NotImplemented
        return (self.class_name, self.name) == (other.class_name, other.name)

    def __hash__(self) -> int:
        return hash((self.class_name, self.name))

    def __str__(self) -> str:
        return self.name

    def __repr__(self) -> str:
        return f"<JavaEnum {self.class_name}.{self.name}>"

    @property
    def class_name(self) -> str | None:
        return self.classdesc.name


class JavaClass:
    """A class (``java.lang.Class``)."""

    __slots__ = ("classdesc",)

    def __init__(self, classdesc: JavaClassDesc):
        self.classdesc = classdesc

    def __repr__(self) -> str:
        return f"<JavaClass {_describe_class(self.classdesc)}>"

    @property
    def name(self) -> str | None:
        return self.classdesc.name


class BlockData(bytes):
    """Primitive data, as written by ``writeInt()``, ``writeUTF()`` and the like, in between objects."""

    __slots__ = ()

    def __repr__(self) -> str:
        return f"BlockData({bytes.__repr__(self)})"


class DataInput:
    """The methods of ``java.io.DataInput``, to read primitive data."""

    def read_fully(self, size: int) -> bytes:
        """Read ``size`` bytes.

        Raises:
            EOFError: If there are less than ``size`` bytes of primitive data before the next object.
        """
        raise NotImplementedError

    def read_boolean(self) -> bool:
        return self.read_fully(1)[0] != 0

    def read_byte(self) -> int:
        return _I8.unpack(self.read_fully(1))[0]

    def read_unsigned_byte(self) -> int:
        return self.read_fully(1)[0]

    def read_short(self) -> int:
        return _I16.unpack(self.read_fully(2))[0]

    def read_unsigned_short(self) -> int:
        return _U16.unpack(self.read_fully(2))[0]

    def read_char(self) -> str:
        return chr(_U16.unpack(self.read_fully(2))[0])

    def read_int(self) -> int:
        return _I32.unpack(self.read_fully(4))[0]

    def read_long(self) -> int:
        return _I64.unpack(self.read_fully(8))[0]

    def read_float(self) -> float:
        return _F32.unpack(self.read_fully(4))[0]

    def read_double(self) -> float:
        return _F64.unpack(self.read_fully(8))[0]

    def read_utf(self) -> str:
        return decode_mutf8(self.read_fully(self.read_unsigned_short()))


class CustomDataReader(DataInput):
    """Reader of the custom data of an object, like the ``ObjectInputStream`` that the ``readObject()`` or
    ``readExternal()`` method of a class receives.

    Args:
        items: The custom data, as a list of :class:`BlockData` and objects.
    """

    def __init__(self, items: list[Any]):
        self.items = items
        self._index = 0
        self._data = b""
        self._offset = 0

    def read_fully(self, size: int) -> bytes:
        if self._offset == len(self._data) and self._index < len(self.items):
            item = self.items[self._index]
            if isinstance(item, BlockData):
                self._data = item
                self._offset = 0
                self._index += 1

        end = self._offset + size
        if end > len(self._data):
            raise EOFError("End of primitive data")
        data = self._data[self._offset : end]
        self._offset = end
        return data

    def read_object(self) -> Any:
        """Read the next object.

        Raises:
            OptionalDataError: If primitive data or the end of the custom data is next.
        """
        if self._offset < len(self._data):
            raise OptionalDataError(len(self._data) - self._offset)
        if self._index == len(self.items):
            raise OptionalDataError(eof=True)

        item = self.items[self._index]
        if isinstance(item, BlockData):
            raise OptionalDataError(len(item))
        self._index += 1
        return item
