from __future__ import annotations

import argparse
import sys
from datetime import date, time, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

from dissect.util.serialization.java.stream import JavaObject, ObjectInputStream, ObjectStreamError, WriteAbortedError


def main() -> int:
    parser = argparse.ArgumentParser(description="Dump the contents of a Java serialization stream.")
    parser.add_argument("file", type=Path, help="Java serialization stream to dump")
    parser.add_argument("--raw", action="store_true", help="don't convert objects of JDK classes to Python values")
    args = parser.parse_args()

    with args.file.open("rb") as fh:
        try:
            stream = ObjectInputStream(fh, classes={} if args.raw else None)
            for index, item in enumerate(stream):
                print_object(item, f"[{index}]")
        except (ObjectStreamError, EOFError) as e:
            print(f"{type(e).__name__}: {e}")
            return 1
    return 0


class _Group:
    """Values that are printed under a label, such as the fields of one class of an object."""

    def __init__(self, children: list[tuple[str, Any]]):
        self.children = children


def print_object(obj: Any, label: str = "") -> None:
    """Print an object as an indented tree.

    Objects, lists and dictionaries that occur more than once are printed in full only the first time.
    """
    seen = set()
    # Use a stack instead of recursion, for deeply nested objects
    stack = [(0, label, obj)]
    while stack:
        indent, label, value = stack.pop()
        text, children = _describe(value, seen)
        if label:
            text = f"{label}: {text}" if text else f"{label}:"
        print(fmt(text, indent))
        stack.extend((indent + 1, child_label, child) for child_label, child in reversed(children))


def _describe(value: Any, seen: set[int]) -> tuple[str, list[tuple[str, Any]]]:
    """Return the text of a value and the labels and values of its children."""
    if isinstance(value, _Group):
        return "", value.children

    if isinstance(value, JavaObject | list | dict):
        if isinstance(value, JavaObject):
            summary = repr(value)
        else:
            summary = f"{type(value).__name__} ({len(value)} item{'' if len(value) == 1 else 's'})"
        if id(value) in seen:
            return f"{summary} (see above)", []
        seen.add(id(value))

        if isinstance(value, list):
            return summary, _items(value)
        if isinstance(value, dict):
            return summary, [(_format(key), item) for key, item in value.items()]

        children = []
        for data in value.class_data:
            group = list(data.values.items())
            if data.classdesc.annotation:
                group.append(("class annotation", _Group(_items(data.classdesc.annotation))))
            if data.annotation:
                group.append(("custom data", _Group(_items(data.annotation))))
            if group:
                children.append((data.classdesc.name or repr(data.classdesc), _Group(group)))
        return summary, children

    if isinstance(value, WriteAbortedError):
        return f"{type(value).__name__}: {value}", [("exception", value.exception)]

    return _format(value), []


def _items(values: list[Any]) -> list[tuple[str, Any]]:
    return [(f"[{index}]", item) for index, item in enumerate(values)]


def _format(value: Any) -> str:
    if isinstance(value, date | time | timedelta | Decimal | UUID):
        return str(value)
    return repr(value)


def fmt(obj: Any, indent: int) -> str:
    return f"{' ' * (indent * 4)}{obj}"


if __name__ == "__main__":
    sys.exit(main())
