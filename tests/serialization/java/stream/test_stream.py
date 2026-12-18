from __future__ import annotations

import math
import struct
from typing import NoReturn

import pytest

from dissect.util.serialization.java.stream import (
    CLASSES,
    BlockData,
    JavaObject,
    ObjectStreamError,
    OptionalDataError,
    WriteAbortedError,
)
from tests.serialization.java.stream.conftest import JDKS, open_stream


@pytest.mark.parametrize("jdk", JDKS)
def test_primitives(jdk: str) -> None:
    """Test reading primitive block data with the typed read methods."""
    with open_stream(jdk, "primitives") as stream:
        with pytest.raises(OptionalDataError) as exc_info:
            stream.read_object()
        assert exc_info.value.length == 55
        assert not exc_info.value.eof

        assert stream.read_boolean() is True
        with pytest.raises(OptionalDataError) as exc_info:
            stream.read_object()
        assert exc_info.value.length == 54

        assert stream.read_byte() == -2
        assert stream.read_short() == -3
        assert stream.read_char() == "€"
        assert stream.read_int() == -4
        assert stream.read_long() == -5
        assert stream.read_float() == 1.5
        assert stream.read_double() == -2.25
        assert stream.read_utf() == "héllo 世界 😀 \x00"

        # The primitive data ends at the next object
        with pytest.raises(EOFError):
            stream.read_int()
        assert stream.read_object() == "between"

        # Primitive data that spans multiple blocks
        assert stream.read_fully(3000) == bytes(i & 0xFF for i in range(3000))
        assert stream.read_int() == 0x01020304

        with pytest.raises(EOFError):
            stream.read_object()


@pytest.mark.parametrize("jdk", JDKS)
def test_primitives_iter(jdk: str) -> None:
    """Test that iterating a stream yields primitive data as merged BlockData."""
    with open_stream(jdk, "primitives") as stream:
        items = list(stream)

    assert items == [
        struct.pack(">?bhHiqfdH", True, -2, -3, 0x20AC, -4, -5, 1.5, -2.25, 23)
        + "héllo 世界 ".encode()
        # Modified UTF-8 encodes a supplementary character as a surrogate pair, and the null character in two bytes
        + b"\xed\xa0\xbd\xed\xb8\x80 \xc0\x80",
        "between",
        # Consecutive blocks are merged
        bytes(i & 0xFF for i in range(3000)) + b"\x01\x02\x03\x04",
    ]
    assert isinstance(items[0], BlockData)
    assert isinstance(items[2], BlockData)


@pytest.mark.parametrize("jdk", JDKS)
def test_strings(jdk: str) -> None:
    """Test reading strings, including modified UTF-8, long strings and shared references."""
    with open_stream(jdk, "strings") as stream:
        items = list(stream)

    assert items == [
        "",
        "hello",
        "héllo wörld",
        "日本国",
        "😀",
        "nul\x00byte",
        "lone \ud800 surrogate",
        # A TC_LONGSTRING
        "".join(chr(ord("a") + i % 26) for i in range(70000)) + "é",
        "shared",
        "shared",
        "shared",
    ]
    assert items[9] is items[8]


@pytest.mark.parametrize("jdk", JDKS)
def test_arrays(jdk: str) -> None:
    """Test reading primitive and object arrays, including arrays that reference themselves."""
    with open_stream(jdk, "arrays") as stream:
        items = list(stream)

    assert items[:12] == [
        b"\x00\x01\xff\x7f\x80",
        "aé😀\ud800",
        [-1, 0, 32767],
        [-(2**31), 0, 2**31 - 1],
        [-(2**63), 0, 2**63 - 1],
        [1.5, -0.0, math.inf],
        [0.1, -math.inf, 5e-324],
        [True, False, True],
        ["a", None, "b"],
        [1, "two", None, [3]],
        [[1, 2], [], None],
        [],
    ]
    assert math.copysign(1, items[5][1]) == -1
    assert all(isinstance(value, bool) for value in items[7])

    # An array that contains itself
    assert len(items[12]) == 2
    assert items[12][0] == "self"
    assert items[12][1] is items[12]

    # An array that contains the same array twice
    assert items[13] == [[7, 8, 9], [7, 8, 9]]
    assert items[13][0] is items[13][1]


@pytest.mark.parametrize("jdk", JDKS)
def test_reset(jdk: str) -> None:
    """Test that TC_RESET clears the handle table and that unshared objects get new handles."""
    with open_stream(jdk, "reset") as stream:
        items = list(stream)

    assert [item.name for item in items] == ["reset"] * 5
    assert items[1] is items[0]
    # After a reset, the writer writes the object and its class again
    assert items[2] is not items[0]
    assert items[2].classdesc is not items[0].classdesc
    # Written with writeUnshared()
    assert items[3] is not items[2]
    assert items[4] is items[2]


@pytest.mark.parametrize("jdk", JDKS)
def test_write_aborted(jdk: str) -> None:
    """Test that an exception written during serialization is yielded as a WriteAbortedError."""
    with open_stream(jdk, "exception") as stream:
        items = list(stream)

    assert len(items) == 4
    for error in (items[0], items[2]):
        assert isinstance(error, WriteAbortedError)
        assert str(error) == (
            "Writing aborted: java.io.NotSerializableException: testdata.Generate$NotSerializableThing"
        )
        assert error.exception.class_name == "java.io.NotSerializableException"
        assert error.exception.detailMessage == "testdata.Generate$NotSerializableThing"

    # The reference in this array only resolves to "after" if the handles are reset after the exception
    assert items[1] == ["after", "after"]
    assert items[3] == "end"


@pytest.mark.parametrize("jdk", JDKS)
def test_write_aborted_read_object(jdk: str) -> None:
    """Test that read_object() raises a WriteAbortedError and the stream continues after it."""
    with open_stream(jdk, "exception") as stream:
        with pytest.raises(WriteAbortedError, match="NotSerializableException"):
            stream.read_object()
        # The stream continues after the exception
        assert stream.read_object() == ["after", "after"]
        with pytest.raises(WriteAbortedError, match="NotSerializableException"):
            stream.read_object()
        assert stream.read_object() == "end"


@pytest.mark.parametrize("jdk", JDKS)
def test_protocol_version_1(jdk: str) -> None:
    """Test that the external data of protocol version 1 streams is rejected."""
    with open_stream(jdk, "protocol1") as stream:
        # Only the external data of externalizable classes differs from protocol version 2
        assert stream.read_object().items() == [("x", 1), ("name", "base")]
        with pytest.raises(ObjectStreamError, match="protocol version 1"):
            stream.read_object()


@pytest.mark.parametrize("jdk", JDKS)
def test_deep(jdk: str) -> None:
    """Test reading object graphs nested deeper than the Python recursion limit."""
    # Nested deeper than the recursion limit of Python
    with open_stream(jdk, "deep") as stream:
        node, nested = stream

    names = []
    while node is not None:
        names.append(node.name)
        node = node.next
    assert names == [f"node{i}" for i in reversed(range(2000))]

    depth = 0
    while nested != ["innermost"]:
        (nested,) = nested
        depth += 1
    assert depth == 500


@pytest.mark.parametrize("jdk", JDKS)
def test_appended(jdk: str) -> None:
    """Test reading multiple serialization streams appended to each other."""
    # Each stream starts with a header and has its own handles
    with open_stream(jdk, "appended") as stream:
        assert list(stream) == ["first", ["first", "x"], "second", ["second", "y"]]


@pytest.mark.parametrize("jdk", JDKS)
def test_classes_override(jdk: str) -> None:
    """Test custom class converters, failing converters and disabling all converters."""

    def fail(obj: JavaObject) -> NoReturn:
        raise ValueError("Unexpected serialized form")

    classes = CLASSES | {"testdata.Generate$Base": lambda obj: (obj.x, obj.name), "java.lang.String": fail}
    with open_stream(jdk, "annotated", classes=classes) as stream:
        assert stream.read_object() == (1, "base")

    # An object stays a JavaObject if its converter fails
    with open_stream(jdk, "objects", classes=CLASSES | {"testdata.Generate$Node": fail}) as stream:
        items = list(stream)
    assert isinstance(items[3], JavaObject)
    assert items[3].next is items[3]

    # Without converters, all objects are a JavaObject
    with open_stream(jdk, "boxed", classes={}) as stream:
        items = list(stream)
    assert all(isinstance(item, JavaObject) for item in items)
    assert items[0].class_name == "java.lang.Boolean"
    assert items[0].value is True
    assert items[5].class_name == "java.lang.Integer"
    assert items[5].classdesc.super_class.name == "java.lang.Number"
    assert items[5].value == -(2**31)
