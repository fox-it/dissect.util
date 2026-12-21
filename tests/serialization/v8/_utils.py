from __future__ import annotations

from typing import TYPE_CHECKING, Any

from dissect.util.serialization.v8 import ValueDeserializer
from tests._utils import absolute_path

if TYPE_CHECKING:
    from pathlib import Path


def path(source: str, name: str) -> Path:
    """Return the path of a value of tests/_tools/serialization/v8/generate.sh."""
    return absolute_path(f"_data/serialization/v8/{source}/{name}.bin")


def read(source: str, name: str) -> Any:
    return ValueDeserializer(path(source, name).read_bytes()).read()
