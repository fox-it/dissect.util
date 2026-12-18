from __future__ import annotations

from contextlib import contextmanager
from typing import TYPE_CHECKING

from dissect.util.serialization.java.stream import ObjectInputStream
from tests._utils import absolute_path

if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path

# The streams are written by tests/_tools/serialization/java/stream/generate.sh, with each of these JDKs
JDKS = ["jdk8", "jdk25"]


def stream_path(jdk: str, name: str) -> Path:
    return absolute_path(f"_data/serialization/java/stream/{jdk}/{name}.ser")


@contextmanager
def open_stream(jdk: str, name: str, **kwargs) -> Generator[ObjectInputStream, None, None]:
    with stream_path(jdk, name).open("rb") as fh:
        yield ObjectInputStream(fh, **kwargs)
