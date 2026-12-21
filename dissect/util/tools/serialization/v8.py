from __future__ import annotations

import argparse
import dataclasses
import sys
from pathlib import Path
from typing import Any, TextIO

from dissect.util.serialization.v8 import DeserializationError, ValueDeserializer
from dissect.util.serialization.v8.object import JSArrayBufferView, JSMap, JSOddball, JSRegExp, JSSparseArray


def main() -> int:
    parser = argparse.ArgumentParser(description="Print the values of V8 serialized data, such as IndexedDB values")
    parser.add_argument("file", type=Path, help="file with V8 serialized data")
    args = parser.parse_args()

    with args.file.open("rb") as fh:
        try:
            deserializer = ValueDeserializer(fh)
            print(f"V8 version {deserializer.version}", end="")
            if deserializer.blink_version is not None:
                print(f", Blink version {deserializer.blink_version}", end="")
            print()

            while True:
                print_value(deserializer.read())
        except EOFError:
            pass
        except DeserializationError as e:
            print(e)
            return 1
    return 0


def print_value(value: Any, file: TextIO | None = None) -> None:
    """Print a deserialized value as an indented tree.

    An object that is referenced more than once is printed once, later references print its type only.
    """
    file = file or sys.stdout
    # Keep the values themselves, so the id of a value can't be reused while printing
    seen = {}
    stack = [(None, value, 0)]
    while stack:
        label, value, indent = stack.pop()
        line = "    " * indent + ("" if label is None else f"{label}: ")

        if (children := _children(value)) is None:
            print(line + _format(value), file=file)
            continue

        if not isinstance(value, _Entry):
            if id(value) in seen:
                print(f"{line}<{_name(value)} shown above>", file=file)
                continue
            seen[id(value)] = value

        print((line + _header(value)).rstrip(), file=file)
        stack.extend((key, child, indent + 1) for key, child in reversed(children))


class _Entry(tuple):
    """An entry of a ``Map``."""

    __slots__ = ()


def _children(value: Any) -> list[tuple[str, Any]] | None:
    if isinstance(value, JSRegExp | JSArrayBufferView):
        return None
    if isinstance(value, JSMap):
        return [(f"[{i}]", _Entry(entry)) for i, entry in enumerate(value)]
    if isinstance(value, _Entry):
        return [("key", value[0]), ("value", value[1])]
    if isinstance(value, list):
        children = [(f"[{i}]", child) for i, child in enumerate(value)]
    elif isinstance(value, dict):
        children = [(repr(key) if isinstance(key, str) else f"[{key}]", child) for key, child in value.items()]
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        return [(field.name, getattr(value, field.name)) for field in dataclasses.fields(value)]
    else:
        return None

    if properties := getattr(value, "properties", None):
        children.extend((repr(key), child) for key, child in properties.items())
    return children


def _name(value: Any) -> str:
    return "Object" if type(value) is dict else type(value).__name__


def _header(value: Any) -> str:
    if isinstance(value, JSSparseArray):
        return f"JSSparseArray (length {value.length})"
    if isinstance(value, _Entry):
        return ""
    if isinstance(value, list):
        return f"{_name(value)} ({len(value)})"
    return _name(value)


def _format(value: Any) -> str:
    if isinstance(value, JSRegExp):
        return f"/{value.source}/{value.flags}"
    if isinstance(value, JSArrayBufferView):
        data = value.data.hex() if value.type == "DataView" else value.tolist()
        return f"{value.type} {data}"
    return repr(value) if isinstance(value, str | bytes | JSOddball) else str(value)


if __name__ == "__main__":
    sys.exit(main())
