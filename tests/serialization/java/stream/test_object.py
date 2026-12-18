from __future__ import annotations

import struct

import pytest

from dissect.util.serialization.java.stream import (
    BlockData,
    JavaClass,
    JavaClassDesc,
    JavaEnum,
    JavaObject,
    OptionalDataError,
)
from tests.serialization.java.stream.conftest import JDKS, open_stream


@pytest.mark.parametrize("jdk", JDKS)
def test_objects(jdk: str) -> None:
    """Test reading plain objects with fields, inheritance and references."""
    with open_stream(jdk, "objects") as stream:
        all_types, derived, child, self_node, first, inner = stream

    assert isinstance(all_types, JavaObject)
    assert all_types.class_name == "testdata.Generate$AllTypes"
    assert repr(all_types) == "<JavaObject testdata.Generate$AllTypes>"
    assert all_types.classdesc.serial_version_uid == 1
    # Primitive fields first, then object fields, both sorted by name
    assert [(field.type_code, field.name, field.type_string) for field in all_types.classdesc.fields] == [
        ("B", "b", None),
        ("C", "c", None),
        ("D", "d", None),
        ("F", "f", None),
        ("I", "i", None),
        ("J", "j", None),
        ("S", "s", None),
        ("Z", "z", None),
        ("[", "array", "[I"),
        ("L", "boxed", "Ljava/lang/Integer;"),
        ("L", "nothing", "Ljava/lang/Object;"),
        ("L", "str", "Ljava/lang/String;"),
    ]
    # Static and transient fields aren't serialized
    assert all_types.items() == [
        ("b", -1),
        ("c", "€"),
        ("d", -0.25),
        ("f", 0.5),
        ("i", -3),
        ("j", -4),
        ("s", -2),
        ("z", True),
        ("array", [1, 2]),
        ("boxed", 1234),
        ("nothing", None),
        ("str", "string"),
    ]
    assert all_types.z is True
    assert all_types["str"] == "string"
    assert "str" in all_types
    assert "ignoredTransient" not in all_types
    assert all_types.get("ignoredStatic") is None
    assert not hasattr(all_types, "ignoredStatic")
    with pytest.raises(KeyError):
        all_types["ignoredStatic"]

    # Both classes have a field x
    assert [desc.name for desc in derived.classdesc.hierarchy()] == [
        "testdata.Generate$Base",
        "testdata.Generate$Derived",
    ]
    assert [desc.serial_version_uid for desc in derived.classdesc.hierarchy()] == [2, 3]
    assert derived.x == 2
    assert derived.name == "base"
    assert derived.keys() == ["x", "name", "y"]
    assert derived.get_class_data("testdata.Generate$Base").values == {"x": 1, "name": "base"}
    assert derived.get_class_data().values == {"x": 2, "y": 3}
    with pytest.raises(KeyError):
        derived.get_class_data("java.lang.Object")

    # The fields of a super class that isn't serializable aren't serialized
    assert child.classdesc.super_class is None
    assert child.items() == [("visible", 5)]

    # Cycles
    assert self_node.name == "self"
    assert self_node.next is self_node
    assert first.name == "first"
    assert first.next.name == "second"
    assert first.next.next is first

    # An inner class refers to its outer object
    assert inner.value == 7
    assert inner["this$0"].class_name == "testdata.Generate"
    assert inner["this$0"].outerField == 8


@pytest.mark.parametrize("jdk", JDKS)
def test_custom_data(jdk: str) -> None:
    """Test reading custom data written by writeObject() and writeExternal()."""
    with open_stream(jdk, "custom") as stream:
        write_object, empty, put_fields, large, external, custom_derived = stream

    # Written by a writeObject() method, after defaultWriteObject()
    assert write_object.classdesc.has_write_method
    assert write_object.field == 1
    assert write_object.get_class_data().annotation == [
        BlockData(b"\x00\x00\x00\x2a"),
        "custom",
        BlockData(b"\x00\x03utf"),
        [1, 2],
    ]
    data = write_object.custom_data()
    with pytest.raises(OptionalDataError) as exc_info:
        data.read_object()
    assert exc_info.value.length == 4
    assert data.read_int() == 42
    with pytest.raises(EOFError):
        data.read_int()
    assert data.read_object() == "custom"
    assert data.read_utf() == "utf"
    assert data.read_object() == [1, 2]
    with pytest.raises(OptionalDataError) as exc_info:
        data.read_object()
    assert exc_info.value.eof

    # A writeObject() method that only calls defaultWriteObject()
    assert empty.field == "value"
    assert empty.get_class_data().annotation == []

    # Written with putFields(), with fields that the class doesn't have
    assert put_fields.items() == [("count", 3), ("virtual", "virtual actual")]

    # Primitive data that spans multiple blocks
    data = large.custom_data()
    assert data.read_int() == 5000
    assert data.read_fully(5000) == bytes((i * 7) & 0xFF for i in range(5000))
    assert data.read_object() == "after"

    # Externalizable objects only have the external data of their own class
    assert external.classdesc.is_externalizable
    assert external.classdesc.has_block_data
    assert len(external.class_data) == 1
    assert external.keys() == []
    data = external.custom_data()
    assert data.read_int() == 5
    assert data.read_utf() == "external"
    assert data.read_object() == "object"
    assert data.read_long() == 6

    # Each class has its own custom data
    assert custom_derived.items() == [("base", 1), ("derived", 2)]
    assert custom_derived.custom_data("testdata.Generate$CustomBase").read_int() == 100
    assert custom_derived.custom_data().read_int() == 200


@pytest.mark.parametrize("jdk", JDKS)
def test_enums(jdk: str) -> None:
    """Test reading enum constants as JavaEnum."""
    with open_stream(jdk, "enums") as stream:
        red, red_again, plus, holder, color_class = stream

    assert isinstance(red, JavaEnum)
    assert red.class_name == "testdata.Generate$Color"
    assert red.name == "RED"
    assert str(red) == "RED"
    assert repr(red) == "<JavaEnum testdata.Generate$Color.RED>"
    assert red.classdesc.is_enum
    assert red.classdesc.super_class.name == "java.lang.Enum"
    assert red_again is red

    # Enum constants are equal by value
    assert red == JavaEnum(red.classdesc, "RED")
    assert hash(red) == hash(JavaEnum(red.classdesc, "RED"))
    assert red != JavaEnum(red.classdesc, "GREEN")
    assert red != "RED"

    # A constant with a body has its own class, but is written with the class of the enum
    assert plus.class_name == "testdata.Generate$Operation"
    assert plus.name == "PLUS"

    assert holder.color.name == "GREEN"
    assert [str(color) for color in holder.colors] == ["RED", "BLUE", "RED"]
    assert holder.colors[0] is red
    assert holder.operation.name == "MINUS"

    assert isinstance(color_class, JavaClass)
    assert color_class.name == "testdata.Generate$Color"
    assert color_class.classdesc is red.classdesc


@pytest.mark.parametrize("jdk", JDKS)
def test_classes(jdk: str) -> None:
    """Test reading class descriptors and Class objects."""
    with open_stream(jdk, "classes") as stream:
        desc, *classes = stream

    assert isinstance(desc, JavaClassDesc)
    assert desc.name == "testdata.Generate$Base"
    assert repr(desc) == "<JavaClassDesc testdata.Generate$Base>"
    assert desc.serial_version_uid == 2
    assert desc.is_serializable
    assert not desc.is_externalizable
    assert not desc.is_enum
    assert not desc.is_proxy
    assert not desc.has_write_method
    assert [(field.type_code, field.name) for field in desc.fields] == [("I", "x"), ("L", "name")]
    assert desc.super_class is None
    assert desc.annotation == []

    assert all(isinstance(cls, JavaClass) for cls in classes)
    assert [cls.name for cls in classes] == [
        "java.lang.String",
        "int",
        "[I",
        "[Ljava.lang.String;",
        "testdata.Generate$Base",
        "java.lang.Runnable",
    ]
    assert classes[4].classdesc is desc
    # Classes that aren't serializable
    assert not classes[1].classdesc.is_serializable
    assert not classes[5].classdesc.is_serializable


@pytest.mark.parametrize("jdk", JDKS)
def test_proxy(jdk: str) -> None:
    """Test reading dynamic proxy objects and their invocation handler."""
    with open_stream(jdk, "proxy") as stream:
        (proxy,) = stream

    assert isinstance(proxy, JavaObject)
    assert proxy.class_name is None
    assert repr(proxy) == "<JavaObject Proxy(java.lang.Runnable, java.lang.Comparable)>"
    assert proxy.classdesc.is_proxy
    assert proxy.classdesc.interfaces == ["java.lang.Runnable", "java.lang.Comparable"]
    assert proxy.classdesc.super_class.name == "java.lang.reflect.Proxy"
    # The invocation handler
    assert proxy.h.class_name == "testdata.Generate$Handler"
    assert proxy.h.name == "handler"


@pytest.mark.parametrize("jdk", JDKS)
def test_lambda(jdk: str) -> None:
    """Test reading a serialized lambda."""
    with open_stream(jdk, "lambda") as stream:
        (function,) = stream

    assert function.class_name == "java.lang.invoke.SerializedLambda"
    assert function.capturingClass.name == "testdata.Generate"
    assert function.functionalInterfaceClass == "java/util/function/Function"
    assert function.functionalInterfaceMethodName == "apply"
    assert function.implClass == "testdata/Generate"
    assert function.implMethodName.startswith("lambda$")
    assert function.capturedArgs == []


@pytest.mark.parametrize("jdk", JDKS)
def test_throwable(jdk: str) -> None:
    """Test reading a Throwable with its stack trace and cause."""
    with open_stream(jdk, "throwable") as stream:
        (error,) = stream

    assert error.class_name == "java.lang.RuntimeException"
    assert error.detailMessage == "outer"
    assert [(e.declaringClass, e.methodName, e.fileName, e.lineNumber) for e in error.stackTrace] == [
        ("testdata.Example", "outer", "Example.java", 20),
        ("testdata.Example", "main", None, -2),
    ]
    assert error.suppressedExceptions == []

    cause = error.cause
    assert cause.class_name == "java.lang.IllegalStateException"
    assert cause.detailMessage == "cause"
    # The cause of a Throwable without a cause is the Throwable itself
    assert cause.cause is cause


@pytest.mark.parametrize("jdk", JDKS)
def test_class_annotations(jdk: str) -> None:
    """Test reading the annotations of class and proxy class descriptors."""
    with open_stream(jdk, "annotated") as stream:
        base, proxy = stream

    assert base.items() == [("x", 1), ("name", "base")]
    assert base.classdesc.annotation == ["codebase Base", BlockData(struct.pack(">i", 4))]
    assert proxy.classdesc.annotation == [BlockData(b"\x00\x05proxy")]
    assert proxy.classdesc.super_class.annotation == ["codebase Proxy", BlockData(struct.pack(">i", 5))]
    assert proxy.h.classdesc.annotation == ["codebase Handler", BlockData(struct.pack(">i", 7))]
    assert proxy.h.name == "handler"


def test_records() -> None:
    """Test reading records from JDK 25."""
    with open_stream("jdk25", "records") as stream:
        point, line = stream

    assert point.class_name == "testdata.GenerateModern$Point"
    assert point.items() == [("x", 1), ("y", 2)]
    assert line.start.items() == [("x", 0), ("y", 0)]
    assert line.end.items() == [("x", 3), ("y", 4)]
    assert line.tags == ["a", "b"]
