from __future__ import annotations

import math
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from uuid import UUID

import pytest

from dissect.util.serialization.java.stream import JavaObject
from tests.serialization.java.stream.conftest import JDKS, open_stream


@pytest.mark.parametrize("jdk", JDKS)
def test_boxed(jdk: str) -> None:
    """Test converting boxed primitives, big numbers and atomics to Python values."""
    with open_stream(jdk, "boxed") as stream:
        items = list(stream)

    assert len(items) == 23
    # Boolean, Byte, Short, Character, Integer, Long and Float
    assert items[0] is True
    assert items[1] is False
    assert items[2:8] == [-1, -2, "€", -(2**31), 2**63 - 1, 1.5]
    # Float and Double
    assert math.isnan(items[8])
    assert items[9] == 0
    assert math.copysign(1, items[9]) == -1
    assert items[10] == math.inf
    # BigInteger
    assert items[11:15] == [0, 123456789012345678901234567890, -98765432109876543210, 2**200]
    # BigDecimal, with its scale
    assert all(isinstance(item, Decimal) for item in items[15:20])
    assert [str(item) for item in items[15:20]] == [
        "0",
        "1.50",
        "-123.456",
        "1E+10",
        "3.14159265358979323846264338327950288419716939937510",
    ]
    # AtomicBoolean, AtomicInteger and AtomicLong
    assert items[20] is True
    assert items[21:] == [-7, 2**40]


@pytest.mark.parametrize("jdk", JDKS)
def test_collections(jdk: str) -> None:
    """Test the classes of serialized lists, sets and other collections."""
    with open_stream(jdk, "collections", classes={}) as stream:
        assert [item.class_name for item in stream] == [
            "java.util.ArrayList",
            "java.util.ArrayList",
            "java.util.LinkedList",
            "java.util.Vector",
            "java.util.Stack",
            "java.util.ArrayDeque",
            "java.util.HashSet",
            "java.util.LinkedHashSet",
            "java.util.TreeSet",
            "java.util.TreeSet",
            "java.util.Arrays$ArrayList",
            "java.util.Collections$UnmodifiableList",
            "java.util.Collections$UnmodifiableList",
            "java.util.Collections$UnmodifiableSet",
            "java.util.Collections$UnmodifiableCollection",
            "java.util.Collections$UnmodifiableSortedSet",
            "java.util.Collections$UnmodifiableNavigableSet",
            "java.util.Collections$SynchronizedList",
            "java.util.Collections$SynchronizedList",
            "java.util.Collections$SynchronizedSet",
            "java.util.Collections$SynchronizedCollection",
            "java.util.Collections$SynchronizedSortedSet",
            "java.util.Collections$SynchronizedNavigableSet",
            "java.util.Collections$EmptyList",
            "java.util.Collections$EmptySet",
            "java.util.Collections$UnmodifiableNavigableSet$EmptyNavigableSet",
            "java.util.Collections$SingletonList",
            "java.util.Collections$SingletonSet",
            "java.util.ArrayList",
        ]

    with open_stream(jdk, "collections") as stream:
        items = list(stream)
    # The order of a HashSet depends on the hash codes of its values
    assert sorted(items[6]) == ["s1", "s2", "s3"]
    assert items[:6] + items[7:28] == [
        [],
        ["a", 1, None, ["nested"]],
        ["x", "y"],
        ["v1", "v2"],
        ["bottom", "top"],
        ["d1", "d2", "d3"],
        ["l3", "l1", "l2"],
        ["t1", "t2", "t3"],
        ["A", "b", "c"],
        ["as", "list"],
        ["u1"],
        ["u2"],
        ["u3"],
        ["u4"],
        ["u5"],
        ["u6"],
        ["y1"],
        ["y2"],
        ["y3"],
        ["y4"],
        ["y5"],
        ["y6"],
        [],
        [],
        [],
        ["one"],
        ["only"],
    ]

    # A list is converted after it is read, so a list that contains itself contains its JavaObject
    assert len(items[28]) == 2
    assert items[28][0] == "self"
    assert isinstance(items[28][1], JavaObject)
    assert items[28][1].class_name == "java.util.ArrayList"


@pytest.mark.parametrize("jdk", JDKS)
def test_maps(jdk: str) -> None:
    """Test the classes of serialized maps."""
    with open_stream(jdk, "maps", classes={}) as stream:
        assert [item.class_name for item in stream] == [
            "java.util.HashMap",
            "java.util.LinkedHashMap",
            "java.util.LinkedHashMap",
            "java.util.TreeMap",
            "java.util.TreeMap",
            "java.util.Hashtable",
            "java.util.Properties",
            "java.util.Properties",
            "java.util.concurrent.ConcurrentHashMap",
            "java.util.Collections$UnmodifiableMap",
            "java.util.Collections$UnmodifiableSortedMap",
            "java.util.Collections$UnmodifiableNavigableMap",
            "java.util.Collections$SynchronizedMap",
            "java.util.Collections$SynchronizedSortedMap",
            "java.util.Collections$SynchronizedNavigableMap",
            "java.util.Collections$EmptyMap",
            "java.util.Collections$UnmodifiableNavigableMap$EmptyNavigableMap",
            "java.util.Collections$SingletonMap",
            "java.util.HashMap",
            "java.util.HashMap",
            "java.util.HashMap",
            "java.util.HashMap",
        ]

    with open_stream(jdk, "maps") as stream:
        items = list(stream)
    assert items[0] == {"k1": "v1", "k2": 2, None: "null key", "null value": None}
    # In the order of the map
    assert list(items[1].items()) == [("z", 1), ("a", 2), ("m", 3)]
    assert list(items[2].items()) == [("second", 2), ("first", 1)]
    assert list(items[3].items()) == [("a", 1), ("b", 2), ("c", 3)]
    assert list(items[4].items()) == [("c", 3), ("b", 2), ("a", 1)]
    assert items[5] == {"h1": "x", "h2": "y"}
    assert items[6] == {"p1": "one", "p2": "two"}

    # A dictionary can't hold the default properties
    assert isinstance(items[7], JavaObject)
    assert items[7].class_name == "java.util.Properties"
    assert items[7].defaults is items[6]

    assert items[8:18] == [
        {"c1": 1, "c2": 2},
        {"um": 1},
        {"us": 2},
        {"un": 3},
        {"ym": 4},
        {"ys": 5},
        {"yn": 6},
        {},
        {},
        {"key": "value"},
    ]

    # Keys that are different in Java (Boolean.TRUE and Integer 1) but equal in Python
    assert isinstance(items[18], JavaObject)
    assert True in items[18].get_class_data().annotation
    assert 1 in items[18].get_class_data().annotation
    # A key that Python can't hash, a list
    assert isinstance(items[19], JavaObject)
    assert ["key"] in items[19].get_class_data().annotation

    assert items[20] == {"inner": {"deep": 1}}

    # A map is converted after it is read, so a map that contains itself contains its JavaObject
    assert list(items[21]) == ["self"]
    assert isinstance(items[21]["self"], JavaObject)
    assert items[21]["self"].class_name == "java.util.HashMap"


@pytest.mark.parametrize("jdk", JDKS)
def test_time(jdk: str) -> None:
    """Test converting java.util.Date, java.sql and java.time classes to Python values."""
    with open_stream(jdk, "time") as stream:
        items = list(stream)

    assert len(items) == 30
    utc = timezone.utc
    assert items[:13] == [
        # Date
        datetime(2023, 11, 14, 22, 13, 20, 123000, tzinfo=utc),
        datetime(1969, 12, 31, 23, 59, 59, tzinfo=utc),
        # Timestamp, java.sql.Date and java.sql.Time
        datetime(2023, 11, 14, 22, 13, 20, 123456, tzinfo=utc),
        datetime(2023, 11, 14, 22, 13, 20, tzinfo=utc),
        datetime(1970, 1, 1, 12, 34, 56, tzinfo=utc),
        # Instant
        datetime(2023, 11, 14, 22, 13, 20, 123456, tzinfo=utc),
        datetime(1969, 12, 31, 23, 59, 59, 500000, tzinfo=utc),
        # LocalDate, LocalTime and LocalDateTime
        date(2024, 2, 29),
        time(14, 0),
        time(14, 30),
        time(14, 30, 15),
        time(14, 30, 15, 123456),
        datetime(2024, 2, 29, 23, 59, 58, 1),  # noqa: DTZ001
    ]
    assert all(item.tzinfo is utc for item in items[:7])
    assert all(item.tzinfo is None for item in items[8:13])

    # OffsetDateTime, and ZonedDateTime with a time zone and with an offset
    assert [item.isoformat() for item in items[13:16]] == [
        "2024-01-02T03:04:05-05:00",
        "2024-07-01T12:00:00+02:00",
        "2024-07-01T12:00:00+05:30",
    ]
    assert [item.tzname() for item in items[14:16]] == ["Europe/Amsterdam", "+05:30"]
    # ZoneId and ZoneOffset
    assert items[16:20] == ["Europe/Amsterdam", "Z", "-03:30", "+01:02:03"]
    # OffsetTime
    assert items[20].isoformat() == "08:15:00+01:00"
    # Duration, with microsecond precision
    assert items[21:24] == [timedelta(minutes=90), timedelta(milliseconds=-1500), timedelta(seconds=1)]
    # Period, Year, YearMonth and MonthDay
    assert items[24:29] == ["P1Y2M3D", "P0D", 2024, "2024-03", "--12-25"]

    # Instant.MAX is out of the range of datetime
    assert isinstance(items[29], JavaObject)
    assert items[29].class_name == "java.time.Ser"


@pytest.mark.parametrize("jdk", JDKS)
def test_values(jdk: str) -> None:
    """Test converting UUID, URI, URL, File and Locale to Python values."""
    with open_stream(jdk, "values") as stream:
        assert list(stream) == [
            # UUID
            UUID("123e4567-e89b-12d3-a456-426614174000"),
            UUID("ffffffff-ffff-ffff-ffff-fffffffffffe"),
            # URI and URL
            "https://user@example.com:8443/path/file?query=1#fragment",
            "https://user@example.com:8443/path/file?query=1#fragment",
            "file:/tmp/test.txt",
            # File
            "/tmp/some file.txt",  # noqa: S108
            # Locale
            "en_US",
            "de",
            "ja_JP_JP_#u-ca-japanese",
            "zh_TW_#Hant",
            "",
        ]


def test_immutable_collections() -> None:
    """Test converting immutable and unmodifiable collections from JDK 25."""
    with open_stream("jdk25", "immutable") as stream:
        items = list(stream)

    # The order of Set.of() and Map.of() with multiple values is random
    assert sorted(items[3]) == ["s1", "s2", "s3"]
    assert items[6] == {"a": 1, "b": 2, "c": 3}
    assert items[:3] + items[4:6] + items[7:] == [
        [],
        [1, 2, 3],
        ["only"],
        {},
        {"k": "v"},
        ["x", None],
        # Collections.unmodifiableSequenced*()
        ["sc"],
        ["ss"],
        {"sm": 1},
    ]
