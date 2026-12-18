from __future__ import annotations

from dissect.util.serialization.java.stream.classes import CLASSES
from dissect.util.serialization.java.stream.exception import (
    ObjectStreamError,
    OptionalDataError,
    StreamCorruptedError,
    WriteAbortedError,
)
from dissect.util.serialization.java.stream.object import (
    BlockData,
    CustomDataReader,
    JavaClass,
    JavaClassData,
    JavaClassDesc,
    JavaEnum,
    JavaField,
    JavaObject,
)
from dissect.util.serialization.java.stream.stream import ObjectInputStream

__all__ = [
    "CLASSES",
    "BlockData",
    "CustomDataReader",
    "JavaClass",
    "JavaClassData",
    "JavaClassDesc",
    "JavaEnum",
    "JavaField",
    "JavaObject",
    "ObjectInputStream",
    "ObjectStreamError",
    "OptionalDataError",
    "StreamCorruptedError",
    "WriteAbortedError",
]
