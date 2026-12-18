from __future__ import annotations

import io
from typing import TYPE_CHECKING

import pytest

from dissect.util.serialization.java.stream import ObjectInputStream
from tests.serialization.java.stream.conftest import stream_path

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture


@pytest.mark.benchmark
@pytest.mark.parametrize(
    "name",
    [
        # Strings, of which one is 70000 characters
        "strings",
        # Arrays of primitives and objects
        "arrays",
        # Objects with fields, inheritance and references
        "objects",
        # 2000 nested objects and 500 nested arrays
        "deep",
        # Objects that are converted to Python values
        "collections",
        "maps",
        "time",
    ],
)
def test_benchmark_read(name: str, benchmark: BenchmarkFixture) -> None:
    """Benchmark reading all items of a stream, from memory."""
    with stream_path("jdk25", name).open("rb") as fh:
        buf = fh.read()

    benchmark(lambda: list(ObjectInputStream(io.BytesIO(buf))))
