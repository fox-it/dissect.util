from __future__ import annotations

import io
import math
import sys
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from dissect.util.serialization.v8 import DeserializationError, InvalidDataError, ValueDeserializer
from dissect.util.serialization.v8.object import Hole, JSArrayBufferView, JSRegExp, JSSparseArray, Undefined
from dissect.util.tools.serialization import v8 as tool
from tests.serialization.v8._utils import path, read

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture

    from dissect.util.serialization.v8.object import JSArray

# The output of Node.js and of IndexedDB of Chromium, by tests/_tools/serialization/v8/generate.sh
SOURCES = ["node26", "chromium136", "chromium161"]


def elements(array: JSArray | JSSparseArray) -> list[Any]:
    # V8 writes an array with holes as a dense or a sparse array, depending on its version
    return array.tolist() if isinstance(array, JSSparseArray) else list(array)


@pytest.mark.parametrize("source", SOURCES)
def test_v8_values(source: str) -> None:
    """Test the primitives, strings, dates, RegExps and arrays of common.mjs."""
    primitives = read(source, "primitives")
    assert math.isnan(primitives.pop("nan"))
    assert math.copysign(1, primitives["negative_zero"]) == -1
    assert primitives == {
        "null": None,
        "undefined": Undefined,
        "true": True,
        "false": False,
        "int": 42,
        "negative": -31337,
        "uint": 2**31,
        "double": 1.5,
        "negative_zero": 0,
        "infinity": -math.inf,
        # MAX_SAFE_INTEGER + 2 rounds to 2**53 as a double
        "max_safe": 2.0**53,
        "max_value": sys.float_info.max,
    }

    assert read(source, "strings") == [
        "",
        "Hello",
        "Québec",
        "\u2603",
        "\U0001f60a",
        "\ud834",
        "\udd1ea",
        "a" * 129,
        "\u00c3\u00a9",
    ]
    assert read(source, "bigints") == [0, 255, 2**64, -(2**64), 2**1024, -(2**53 - 1)]
    assert read(source, "wrappers") == ["s", True, False, 3, 1]

    dates = read(source, "dates")
    assert dates[:2] == [
        datetime(2024, 1, 2, 3, 4, 5, 678000, tzinfo=timezone.utc),
        datetime(1969, 12, 31, 23, 59, 59, 999000, tzinfo=timezone.utc),
    ]
    # Out of the range of datetime, and an invalid date
    assert dates[2] == -8.64e15
    assert math.isnan(dates[3])

    assert read(source, "regexps") == [
        JSRegExp("xyz", ""),
        JSRegExp("xyz", "dgimsy"),
        JSRegExp("[\\p{L}--[a-z]]", "v"),
        JSRegExp("\\u{1F600}", "u"),
    ]
    assert read(source, "keys") == {
        "0": 255,
        "1": 255,
        "length": 2,
        "4294967294": "max index",
        "4294967295": "not an index",
        "-1": "negative",
    }
    assert read(source, "buffers") == {"empty": b"", "bytes": b"\x00\x80\xff"}

    arrays = read(source, "arrays")
    assert arrays["dense"] == [1, 2, 3]
    assert elements(arrays["holes"]) == [1, Hole, Undefined, 4]
    assert elements(arrays["leading_holes"]) == [Hole, Hole, 3, Hole, Hole]
    assert elements(arrays["properties"]) == [1, Hole, 3]
    assert arrays["properties"].properties == {"foo": "bar"}
    assert arrays["sparse"] == {5: "five", 1000000: "last"}
    assert arrays["sparse"].length == 1000001
    assert arrays["sparse"].properties == {"foo": "bar"}


@pytest.mark.parametrize("source", SOURCES)
def test_v8_references(source: str) -> None:
    """Test that cycles and shared objects resolve to the same Python object."""
    circular = read(source, "circular")
    assert circular["name"] == "root"
    assert circular["self"] is circular
    assert len(circular["list"]) == 2
    assert all(item is circular for item in circular["list"])

    collections = read(source, "collections")
    key = collections["shared_key"]
    assert key == {"key": True}
    assert collections["map"] == [(1, "number"), ("1", "string"), (True, "boolean"), (key, "object")]
    assert collections["map"][3][0] is key
    assert collections["map"].get(1) == "number"
    assert collections["map"].get(True) == "boolean"
    assert collections["map"].get(key) == "object"
    assert collections["set"] == [1, "1", True, key, None]
    assert collections["set"][3] is key
    self_map = collections["self_map"]
    assert len(self_map) == 1
    assert self_map[0][0] is self_map
    assert self_map[0][1] is self_map

    errors = read(source, "errors")
    assert [(error.name, error.message) for error in errors] == [
        ("Error", None),
        ("Error", "message"),
        ("SyntaxError", "syntax"),
        ("EvalError", "eval"),
        ("RangeError", "range"),
        ("ReferenceError", "reference"),
        ("URIError", "uri"),
        ("Error", "self"),
    ]
    assert errors[0].stack.startswith("Error\n    at commonValues ")
    assert errors[1].cause is Undefined
    assert (errors[2].cause.name, errors[2].cause.message, errors[2].cause.cause) == ("TypeError", "type", None)
    assert errors[7].cause is errors[7]


VIEWS = {
    "int8": ("Int8Array", [-1, 0, 1]),
    "uint8": ("Uint8Array", [1, 2, 3]),
    "clamped": ("Uint8ClampedArray", [255]),
    "int16": ("Int16Array", [-2, 2]),
    "uint16": ("Uint16Array", [65535]),
    "int32": ("Int32Array", [-3]),
    "uint32": ("Uint32Array", [4294967295]),
    "float16": ("Float16Array", [1.5]),
    "float32": ("Float32Array", [0.5]),
    "float64": ("Float64Array", [0.1]),
    "bigint64": ("BigInt64Array", [-1]),
    "biguint64": ("BigUint64Array", [2**64 - 1]),
    "subarray": ("Uint16Array", [0x0302, 0x0504, 0x0706]),
    "shared_a": ("Uint8Array", [0, 1, 2, 3]),
    "length_tracking": ("Uint16Array", [0x0403, 0x0605, 0x0807]),
    "fixed_on_resizable": ("Uint8Array", [1, 2]),
}


def test_v8_views_node() -> None:
    """Test the typed arrays that Node.js writes as host objects."""
    # Node.js writes views as host objects, with a copy of the bytes of the view only
    values = read("node26", "views_node")
    assert {name: (values[name].type, values[name].tolist()) for name in VIEWS} == VIEWS
    assert values["dataview"] == JSArrayBufferView("DataView", bytes(range(4, 12)), 0, 8)
    assert values["subarray"].byte_offset == 0
    assert values["shared_b"].buffer is not values["shared_a"].buffer
    assert values["length_tracking"].length_tracking is False
    assert values["resizable"] == b"\x00" * 4
    assert values["buffer"] == JSArrayBufferView("Buffer", b"buffer", 0, 6)


# V8 writes views after their ArrayBuffer: version 15 in Node.js and Chromium 136, version 16 in Chromium 161
@pytest.mark.parametrize(
    ("source", "name"), [("node26", "views_v8"), ("chromium136", "views"), ("chromium161", "views")]
)
def test_v8_views(source: str, name: str) -> None:
    """Test typed arrays and DataViews written after their ArrayBuffer, in versions 15 and 16."""
    values = read(source, name)
    assert {name: (values[name].type, values[name].tolist()) for name in VIEWS} == VIEWS

    dataview = values["dataview"]
    assert (dataview.type, dataview.byte_offset, dataview.data) == ("DataView", 4, bytes(range(4, 12)))
    with pytest.raises(TypeError):
        dataview.tolist()

    # The views of one ArrayBuffer share it
    shared = values["shared_a"].buffer
    assert shared == bytes(range(16))
    assert all(values[name].buffer is shared for name in ("dataview", "subarray", "shared_b"))
    assert values["subarray"].byte_offset == 2
    assert values["shared_b"].data == bytes(range(4, 12))

    assert values["resizable"] == b"\x00" * 4
    # A view that follows the length of a resizable ArrayBuffer has no length of its own
    length_tracking = values["length_tracking"]
    assert (length_tracking.byte_length, length_tracking.length_tracking, length_tracking.backed_by_rab) == (
        0,
        True,
        True,
    )
    assert length_tracking.buffer == bytes(range(1, 9))
    fixed = values["fixed_on_resizable"]
    assert (fixed.length_tracking, fixed.backed_by_rab) == (False, True)
    assert fixed.buffer is length_tracking.buffer


def test_v8_node_immutable() -> None:
    """Test the immutable ArrayBuffers of Node.js."""
    # Node.js writes an immutable ArrayBuffer and the buffer of a view of one as a value
    assert read("node26", "immutable") == b"\x07\x08\x09"
    view = read("node26", "immutable_view")
    assert (view.type, view.tolist()) == ("Uint16Array", [1, 2])


def test_v8_multiple_values() -> None:
    """Test reading several values from one file object."""
    with path("node26", "multiple").open("rb") as fh:
        deserializer = ValueDeserializer(fh)
        first = deserializer.read()
        second = deserializer.read()
        assert deserializer.read() == "third"
        with pytest.raises(EOFError):
            deserializer.read()

    assert first == {"first": True}
    assert second["ref"] is first


def test_v8_file_offset() -> None:
    """Test reading from the position of a file object, with only the headers read on construction."""
    # IndexedDB stores the key in front of the value
    fh = io.BytesIO(b"key" + path("chromium161", "views").read_bytes())
    fh.seek(3)
    deserializer = ValueDeserializer(fh)
    # The header of Blink, with its trailer offset, and the header of V8
    assert deserializer.fh.tell() == 2 + 13 + 2
    assert deserializer.read()["uint8"].tolist() == [1, 2, 3]


def test_v8_deep() -> None:
    """Test nesting deeper than the Python recursion limit."""
    value = read("node26", "deep")
    for _ in range(3000):
        assert len(value) == 1
        value = value[0]
    assert value == "bottom"


# The vectors of V8 are from test/unittests/objects/value-serializer-unittest.cc
@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # Version 0, without a header
        ("5400", True),
        # The hole at index 0 and undefined at index 1 of a sparse array
        ("ff09610249025f400102", JSSparseArray(2, {1: Undefined})),
        # A String object with UTF-8 before version 12, as Blink wrote it with the object count of version 9
        ("ff093f0073075175c3a962656300", "Québec"),
        # A reference to a String object, which has an ID like other objects
        ("ff093f006f3f015301613f0173003f025301623f025e017b0200", {"a": "", "b": ""}),
        # The flags of a RegExp of version 11
        ("ff093f005203666f6f3f", JSRegExp("foo", "gimsuy")),
    ],
    ids=["v0", "sparse-hole", "string-object-utf8", "string-object-reference", "regexp-flags"],
)
def test_v8_vectors(data: str, expected: Any) -> None:
    """Test the decode vectors of the V8 unit tests."""
    value = ValueDeserializer(bytes.fromhex(data)).read()
    assert value == expected
    assert type(value) is type(expected)
    assert getattr(value, "length", None) == getattr(expected, "length", None)


def test_v8_vectors_references() -> None:
    """Test arrays that contain themselves, from the V8 unit tests."""
    array = ValueDeserializer(bytes.fromhex("ff093f0041013f015e0024000100")).read()
    assert array[0] is array

    sparse = ValueDeserializer(bytes.fromhex("ff093f0061e8073f01498e083f015e004001e807")).read()
    assert sparse.length == 1000
    assert sparse[519] is sparse


def test_v8_broken_version_13() -> None:
    """Test the retry for version 13 data with view flags, from the V8 unit tests."""
    deserializer = ValueDeserializer(bytes.fromhex("ff0d6f7b006f220161420056420000e84722037265665e007b02"))
    first = deserializer.read()
    second = deserializer.read()
    assert second["a"] == JSArrayBufferView("Uint8Array", b"", 0, 0)
    assert second["ref"] is first


@pytest.mark.parametrize(
    ("data", "exception"),
    [
        ("ff", InvalidDataError),
        ("ff7f5f", DeserializationError),
        ("ff09418080808004", InvalidDataError),
        ("ff094202000056420301", InvalidDataError),
        ("ff0942040000000056770102", InvalidDataError),
    ],
    ids=["no-version", "future-version", "array-length", "view-out-of-range", "view-alignment"],
)
def test_v8_invalid(data: str, exception: type[Exception]) -> None:
    """Test that invalid data from the V8 unit tests raises the right exception."""
    with pytest.raises(DeserializationError) as excinfo:
        ValueDeserializer(bytes.fromhex(data)).read()
    assert excinfo.type is exception


def test_v8_tool(capsys: pytest.CaptureFixture) -> None:
    """Test the output of dissect-deserialize-v8."""
    with patch.object(sys, "argv", ["dissect-deserialize-v8", str(path("node26", "collections"))]):
        assert tool.main() == 0

    assert capsys.readouterr().out == (
        "V8 version 15\n"
        "Object\n"
        "    'map': JSMap (4)\n"
        "        [0]:\n"
        "            key: 1\n"
        "            value: 'number'\n"
        "        [1]:\n"
        "            key: '1'\n"
        "            value: 'string'\n"
        "        [2]:\n"
        "            key: True\n"
        "            value: 'boolean'\n"
        "        [3]:\n"
        "            key: Object\n"
        "                'key': True\n"
        "            value: 'object'\n"
        "    'set': JSSet (5)\n"
        "        [0]: 1\n"
        "        [1]: '1'\n"
        "        [2]: True\n"
        "        [3]: <Object shown above>\n"
        "        [4]: None\n"
        "    'self_map': JSMap (1)\n"
        "        [0]:\n"
        "            key: <JSMap shown above>\n"
        "            value: <JSMap shown above>\n"
        "    'shared_key': <Object shown above>\n"
    )


@pytest.mark.benchmark
def test_benchmark_v8(benchmark: BenchmarkFixture) -> None:
    """Benchmark a deeply nested value."""
    data = path("node26", "deep").read_bytes()
    assert len(benchmark(lambda: ValueDeserializer(data).read())) == 1


@pytest.mark.benchmark
def test_benchmark_node(benchmark: BenchmarkFixture) -> None:
    """Benchmark the host objects of Node.js."""
    data = path("node26", "views_node").read_bytes()
    value = benchmark(lambda: ValueDeserializer(data).read())
    assert {name: (value[name].type, value[name].tolist()) for name in VIEWS} == VIEWS
