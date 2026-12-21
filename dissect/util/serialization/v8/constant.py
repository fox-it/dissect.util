from __future__ import annotations

LATEST_VERSION = 16
"""The latest version of the V8 serialization format"""

BLINK_MIN_ENVELOPE_VERSION = 16
"""The first version of Blink that writes a header of its own before the V8 header"""
BLINK_MIN_TRAILER_VERSION = 21
"""The first version of Blink that writes the offset and size of a trailer in its header"""
TAG_TRAILER_OFFSET = 0xFE
"""The tag in the header of Blink in front of the offset and size of the trailer"""

IDB_WRAPPED_VERSION = 17
"""The version of Blink that IndexedDB uses in the header of a value that it stored in another form"""
IDB_REPLACE_WITH_BLOB = 0x01
IDB_COMPRESSED_WITH_SNAPPY = 0x02

TAG_VERSION = 0xFF
TAG_PADDING = 0x00
TAG_VERIFY_OBJECT_COUNT = ord("?")
TAG_THE_HOLE = ord("-")
TAG_UNDEFINED = ord("_")
TAG_NULL = ord("0")
TAG_TRUE = ord("T")
TAG_FALSE = ord("F")
TAG_INT32 = ord("I")
TAG_UINT32 = ord("U")
TAG_DOUBLE = ord("N")
TAG_BIGINT = ord("Z")
TAG_UTF8_STRING = ord("S")
TAG_ONE_BYTE_STRING = ord('"')
TAG_TWO_BYTE_STRING = ord("c")
TAG_OBJECT_REFERENCE = ord("^")
TAG_BEGIN_JS_OBJECT = ord("o")
TAG_END_JS_OBJECT = ord("{")
TAG_BEGIN_SPARSE_JS_ARRAY = ord("a")
TAG_END_SPARSE_JS_ARRAY = ord("@")
TAG_BEGIN_DENSE_JS_ARRAY = ord("A")
TAG_END_DENSE_JS_ARRAY = ord("$")
TAG_DATE = ord("D")
TAG_TRUE_OBJECT = ord("y")
TAG_FALSE_OBJECT = ord("x")
TAG_NUMBER_OBJECT = ord("n")
TAG_BIGINT_OBJECT = ord("z")
TAG_STRING_OBJECT = ord("s")
TAG_REGEXP = ord("R")
TAG_BEGIN_JS_MAP = ord(";")
TAG_END_JS_MAP = ord(":")
TAG_BEGIN_JS_SET = ord("'")
TAG_END_JS_SET = ord(",")
TAG_ARRAY_BUFFER = ord("B")
TAG_IMMUTABLE_ARRAY_BUFFER = ord("C")
TAG_SHARED_IMMUTABLE_ARRAY_BUFFER = ord("E")
TAG_RESIZABLE_ARRAY_BUFFER = ord("~")
TAG_ARRAY_BUFFER_TRANSFER = ord("t")
TAG_ARRAY_BUFFER_VIEW = ord("V")
TAG_SHARED_ARRAY_BUFFER = ord("u")
TAG_SHARED_OBJECT = ord("p")
TAG_WASM_MODULE_TRANSFER = ord("w")
TAG_HOST_OBJECT = ord("\\")
TAG_WASM_MEMORY_TRANSFER = ord("m")
TAG_ERROR = ord("r")
"""Serialization tags of V8"""

TRANSFER_TAGS = {
    TAG_SHARED_IMMUTABLE_ARRAY_BUFFER: "shared immutable ArrayBuffer",
    TAG_ARRAY_BUFFER_TRANSFER: "transferred ArrayBuffer",
    TAG_SHARED_ARRAY_BUFFER: "SharedArrayBuffer",
    TAG_SHARED_OBJECT: "shared object",
    TAG_WASM_MODULE_TRANSFER: "WebAssembly.Module",
    TAG_WASM_MEMORY_TRANSFER: "WebAssembly.Memory",
}
"""Tags of values that are shared with or moved to the receiver of a message, so their content is not in the data"""

ARRAY_BUFFER_VIEW_TYPES = {
    ord("b"): ("Int8Array", "b"),
    ord("B"): ("Uint8Array", "B"),
    ord("C"): ("Uint8ClampedArray", "B"),
    ord("w"): ("Int16Array", "h"),
    ord("W"): ("Uint16Array", "H"),
    ord("d"): ("Int32Array", "i"),
    ord("D"): ("Uint32Array", "I"),
    ord("h"): ("Float16Array", "e"),
    ord("f"): ("Float32Array", "f"),
    ord("F"): ("Float64Array", "d"),
    ord("q"): ("BigInt64Array", "q"),
    ord("Q"): ("BigUint64Array", "Q"),
    ord("?"): ("DataView", None),
}
"""The tags of ArrayBuffer views, with their type and the struct format of their elements"""

VIEW_FORMATS = dict(ARRAY_BUFFER_VIEW_TYPES.values()) | {"Buffer": "B"}
"""The struct format of the elements of each type of ArrayBuffer view"""

VIEW_FLAG_LENGTH_TRACKING = 0x01
VIEW_FLAG_BACKED_BY_RAB = 0x02

ERROR_PROTOTYPES = {
    ord("E"): "EvalError",
    ord("R"): "RangeError",
    ord("F"): "ReferenceError",
    ord("S"): "SyntaxError",
    ord("T"): "TypeError",
    ord("U"): "URIError",
}
ERROR_MESSAGE = ord("m")
ERROR_CAUSE = ord("c")
ERROR_STACK = ord("s")
ERROR_END = ord(".")

REGEXP_FLAGS = (
    (0x001, "g"),
    (0x002, "i"),
    (0x004, "m"),
    (0x008, "y"),
    (0x010, "u"),
    (0x020, "s"),
    (0x040, "l"),
    (0x080, "d"),
    (0x100, "v"),
)
"""The bits of the flags of a RegExp, with their letter"""

NODE_VIEW_TYPES = (
    "Int8Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "Int16Array",
    "Uint16Array",
    "Int32Array",
    "Uint32Array",
    "Float32Array",
    "Float64Array",
    "DataView",
    "Buffer",
    "BigInt64Array",
    "BigUint64Array",
    "Float16Array",
)
"""The types of ArrayBuffer views that Node.js writes as host objects, by index"""
NODE_NESTED_ARRAY_BUFFER_FLAG = 0x80000000
