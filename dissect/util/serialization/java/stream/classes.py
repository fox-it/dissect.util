from __future__ import annotations

import uuid
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from dissect.util.ts import from_unix_ms, from_unix_ns

if TYPE_CHECKING:
    from collections.abc import Callable

    from dissect.util.serialization.java.stream.object import CustomDataReader, JavaObject

_U64_MASK = (1 << 64) - 1


def parse_value(obj: JavaObject) -> Any:
    """Parse a boxed primitive, such as ``java.lang.Integer``, or an atomic number, such as ``AtomicLong``."""
    return obj["value"]


def parse_atomic_boolean(obj: JavaObject) -> bool:
    return obj["value"] != 0


def parse_big_integer(obj: JavaObject) -> int:
    return obj["signum"] * int.from_bytes(obj["magnitude"], "big")


def parse_big_decimal(obj: JavaObject) -> Decimal:
    unscaled = obj["intVal"]
    if not isinstance(unscaled, int):
        raise TypeError(f"Unexpected unscaled value of BigDecimal: {unscaled!r}")
    return Decimal(f"{unscaled}E{-obj['scale']}")


def parse_array_list(obj: JavaObject) -> list[Any]:
    data = obj.custom_data("java.util.ArrayList")
    data.read_int()  # Capacity
    return [data.read_object() for _ in range(obj["size"])]


def parse_linked_list(obj: JavaObject) -> list[Any]:
    data = obj.custom_data("java.util.LinkedList")
    return [data.read_object() for _ in range(data.read_int())]


def parse_array_deque(obj: JavaObject) -> list[Any]:
    data = obj.custom_data("java.util.ArrayDeque")
    return [data.read_object() for _ in range(data.read_int())]


def parse_vector(obj: JavaObject) -> list[Any]:
    """Parse a ``java.util.Vector`` or ``java.util.Stack``."""
    return obj["elementData"][: obj["elementCount"]]


def parse_hash_set(obj: JavaObject) -> list[Any]:
    """Parse a ``java.util.HashSet`` or ``java.util.LinkedHashSet``, as a list because values may not be hashable."""
    data = obj.custom_data("java.util.HashSet")
    data.read_int()  # Capacity
    data.read_float()  # Load factor
    return [data.read_object() for _ in range(data.read_int())]


def parse_tree_set(obj: JavaObject) -> list[Any]:
    """Parse a ``java.util.TreeSet``, as a list because values may not be hashable."""
    data = obj.custom_data("java.util.TreeSet")
    data.read_object()  # Comparator
    return [data.read_object() for _ in range(data.read_int())]


def parse_arrays_list(obj: JavaObject) -> list[Any]:
    """Parse the list of ``java.util.Arrays.asList()``."""
    return obj["a"]


def parse_immutable_collection(obj: JavaObject) -> list[Any] | dict[Any, Any] | JavaObject:
    """Parse ``java.util.CollSer``, the serialized form of the collections of ``List.of()``, ``Set.of()`` and
    ``Map.of()``.
    """
    data = obj.custom_data("java.util.CollSer")
    values = [data.read_object() for _ in range(data.read_int())]

    kind = obj["tag"] & 0xFF
    if kind in (1, 2, 4):  # List, set and list that allows null
        return values
    if kind == 3:  # Map, with alternating keys and values
        return _to_dict(obj, list(zip(values[::2], values[1::2], strict=True)))
    return obj


def parse_empty_collection(obj: JavaObject) -> list[Any]:
    return []


def parse_singleton(obj: JavaObject) -> list[Any]:
    return [obj["element"]]


def parse_wrapped_collection(obj: JavaObject) -> Any:
    """Parse the wrappers of ``Collections.unmodifiableCollection()``, ``Collections.synchronizedList()`` and the
    like.
    """
    return obj["c"]


def parse_hash_map(obj: JavaObject) -> dict[Any, Any] | JavaObject:
    """Parse a ``java.util.HashMap`` or ``java.util.LinkedHashMap``."""
    data = obj.custom_data("java.util.HashMap")
    data.read_int()  # Number of buckets
    return _read_map(obj, data, data.read_int())


def parse_tree_map(obj: JavaObject) -> dict[Any, Any] | JavaObject:
    data = obj.custom_data("java.util.TreeMap")
    return _read_map(obj, data, data.read_int())


def parse_hashtable(obj: JavaObject) -> dict[Any, Any] | JavaObject:
    data = obj.custom_data("java.util.Hashtable")
    data.read_int()  # Length
    return _read_map(obj, data, data.read_int())


def parse_properties(obj: JavaObject) -> dict[Any, Any] | JavaObject:
    """Parse a ``java.util.Properties``, unless it has default properties, which a dictionary can't hold."""
    if obj["defaults"] is not None:
        return obj
    return parse_hashtable(obj)


def parse_concurrent_hash_map(obj: JavaObject) -> dict[Any, Any] | JavaObject:
    data = obj.custom_data("java.util.concurrent.ConcurrentHashMap")
    pairs = []
    # The entries end with a null key and value
    while (key := data.read_object()) is not None and (value := data.read_object()) is not None:
        pairs.append((key, value))
    return _to_dict(obj, pairs)


def parse_empty_map(obj: JavaObject) -> dict[Any, Any]:
    return {}


def parse_singleton_map(obj: JavaObject) -> dict[Any, Any] | JavaObject:
    return _to_dict(obj, [(obj["k"], obj["v"])])


def parse_wrapped_map(obj: JavaObject) -> Any:
    """Parse the wrappers of ``Collections.unmodifiableMap()``, ``Collections.synchronizedMap()`` and the like."""
    return obj["m"]


def _read_map(obj: JavaObject, data: CustomDataReader, size: int) -> dict[Any, Any] | JavaObject:
    return _to_dict(obj, [(data.read_object(), data.read_object()) for _ in range(size)])


def _to_dict(obj: JavaObject, pairs: list[tuple[Any, Any]]) -> dict[Any, Any] | JavaObject:
    """Return the dictionary of ``pairs``, or ``obj`` if the keys don't fit in a dictionary."""
    try:
        result = dict(pairs)
    except TypeError:
        # A key that Python can't hash, such as a list
        return obj

    if len(result) != len(pairs):
        # Keys that are different in Java but equal in Python, such as Integer 1 and Long 1
        return obj
    return result


def parse_date(obj: JavaObject) -> datetime:
    """Parse a ``java.util.Date``, ``java.sql.Date`` or ``java.sql.Time``."""
    return from_unix_ms(obj.custom_data("java.util.Date").read_long())


def parse_timestamp(obj: JavaObject) -> datetime:
    """Parse a ``java.sql.Timestamp``, with microsecond precision."""
    millis = obj.custom_data("java.util.Date").read_long()
    # Like the division of Java, which rounds towards zero
    seconds = abs(millis) // 1000 * (-1 if millis < 0 else 1)
    return from_unix_ns(seconds * 1_000_000_000 + obj["nanos"])


def parse_java_time(obj: JavaObject) -> Any:
    """Parse ``java.time.Ser``, the serialized form of the classes of ``java.time``.

    These are converted to Python values with microsecond precision:

    - ``Duration``: ``timedelta``
    - ``Instant``: ``datetime`` in UTC
    - ``LocalDate``, ``LocalTime`` and ``LocalDateTime``: ``date``, ``time`` and naive ``datetime``
    - ``OffsetTime`` and ``OffsetDateTime``: ``time`` and ``datetime`` with a fixed offset
    - ``ZonedDateTime``: ``datetime`` with a fixed offset, named after the time zone, such as ``Europe/Amsterdam``
    - ``ZoneId`` and ``ZoneOffset``: ``str`` of the ID, such as ``Europe/Amsterdam`` or ``+01:00``
    - ``Year``: ``int``
    - ``YearMonth``, ``MonthDay`` and ``Period``: ``str`` in ISO 8601 format, such as ``2024-03``, ``--12-25`` and
      ``P1Y2M3D``
    """
    data = obj.custom_data("java.time.Ser")
    return _read_java_time(data, data.read_byte())


def _read_java_time(data: CustomDataReader, kind: int) -> Any:
    if kind == 1:  # Duration
        return timedelta(seconds=data.read_long(), microseconds=data.read_int() // 1000)
    if kind == 2:  # Instant
        return from_unix_ns(data.read_long() * 1_000_000_000 + data.read_int())
    if kind == 3:  # LocalDate
        return _read_local_date(data)
    if kind == 4:  # LocalTime
        return _read_local_time(data)
    if kind == 5:  # LocalDateTime
        return datetime.combine(_read_local_date(data), _read_local_time(data))
    if kind == 6:  # ZonedDateTime
        local = datetime.combine(_read_local_date(data), _read_local_time(data))
        offset = _read_zone_offset(data)
        zone = _read_java_time(data, data.read_byte())
        return local.replace(tzinfo=timezone(timedelta(seconds=offset), zone))
    if kind == 7:  # ZoneRegion
        return data.read_utf()
    if kind == 8:  # ZoneOffset
        return _zone_offset_id(_read_zone_offset(data))
    if kind == 9:  # OffsetTime
        local = _read_local_time(data)
        return local.replace(tzinfo=timezone(timedelta(seconds=_read_zone_offset(data))))
    if kind == 10:  # OffsetDateTime
        local = datetime.combine(_read_local_date(data), _read_local_time(data))
        return local.replace(tzinfo=timezone(timedelta(seconds=_read_zone_offset(data))))
    if kind == 11:  # Year
        return data.read_int()
    if kind == 12:  # YearMonth
        year = data.read_int()
        return f"{_format_year(year)}-{data.read_byte():02d}"
    if kind == 13:  # MonthDay
        month = data.read_byte()
        return f"--{month:02d}-{data.read_byte():02d}"
    if kind == 14:  # Period
        years, months, days = data.read_int(), data.read_int(), data.read_int()
        if not (years or months or days):
            return "P0D"
        return "P" + "".join(f"{value}{unit}" for value, unit in ((years, "Y"), (months, "M"), (days, "D")) if value)
    raise ValueError(f"Unknown type of java.time.Ser: {kind}")


def _read_local_date(data: CustomDataReader) -> date:
    year = data.read_int()
    month = data.read_byte()
    return date(year, month, data.read_byte())


def _read_local_time(data: CustomDataReader) -> time:
    # The time ends at the first negative (inverted) component
    hour = data.read_byte()
    minute = second = nano = 0
    if hour < 0:
        hour = ~hour
    elif (minute := data.read_byte()) < 0:
        minute = ~minute
    elif (second := data.read_byte()) < 0:
        second = ~second
    else:
        nano = data.read_int()
    return time(hour, minute, second, nano // 1000)


def _read_zone_offset(data: CustomDataReader) -> int:
    # In units of 15 minutes, or 127 followed by the offset in seconds
    offset = data.read_byte()
    return data.read_int() if offset == 127 else offset * 900


def _zone_offset_id(seconds: int) -> str:
    """Return the ID of a zone offset, like ``java.time.ZoneOffset.getId()``."""
    if seconds == 0:
        return "Z"
    hours, remainder = divmod(abs(seconds), 3600)
    minutes, seconds_of_minute = divmod(remainder, 60)
    result = f"{'-' if seconds < 0 else '+'}{hours:02d}:{minutes:02d}"
    if seconds_of_minute:
        result += f":{seconds_of_minute:02d}"
    return result


def _format_year(year: int) -> str:
    """Format a year like ``java.time.YearMonth.toString()``, with at least four digits."""
    return f"{'-' if year < 0 else ''}{abs(year):04d}"


def parse_uuid(obj: JavaObject) -> uuid.UUID:
    return uuid.UUID(int=((obj["mostSigBits"] & _U64_MASK) << 64) | (obj["leastSigBits"] & _U64_MASK))


def parse_uri(obj: JavaObject) -> str:
    return obj["string"]


def parse_url(obj: JavaObject) -> str:
    """Parse a ``java.net.URL``, like ``java.net.URL.toExternalForm()``."""
    authority, host, port = obj["authority"], obj["host"], obj["port"]
    if authority is None and (host or port != -1):
        authority = (host or "") if port == -1 else f"{host or ''}:{port}"

    result = f"{obj['protocol']}:"
    if authority:
        result += f"//{authority}"
    result += obj["file"] or ""
    if obj["ref"] is not None:
        result += f"#{obj['ref']}"
    return result


def parse_file(obj: JavaObject) -> str:
    return obj["path"]


def parse_locale(obj: JavaObject) -> str:
    """Parse a ``java.util.Locale``, like ``java.util.Locale.toString()``, such as ``en_US`` or ``zh_TW_#Hant``."""
    language = obj.get("language", "")
    region = obj.get("country", "")
    variant = obj.get("variant", "")
    script = obj.get("script", "")
    extensions = obj.get("extensions", "")

    result = language
    if region or (language and (variant or script or extensions)):
        result += f"_{region}"
    if variant and (language or region):
        result += f"_{variant}"
    if script and (language or region):
        result += f"_#{script}"
    if extensions and (language or region):
        result += f"_{extensions}" if script else f"_#{extensions}"
    return result


CLASSES: dict[str, Callable[[JavaObject], Any]] = {
    # Boxed primitives and numbers
    "java.lang.Boolean": parse_value,
    "java.lang.Byte": parse_value,
    "java.lang.Character": parse_value,
    "java.lang.Double": parse_value,
    "java.lang.Float": parse_value,
    "java.lang.Integer": parse_value,
    "java.lang.Long": parse_value,
    "java.lang.Short": parse_value,
    "java.math.BigDecimal": parse_big_decimal,
    "java.math.BigInteger": parse_big_integer,
    "java.util.concurrent.atomic.AtomicBoolean": parse_atomic_boolean,
    "java.util.concurrent.atomic.AtomicInteger": parse_value,
    "java.util.concurrent.atomic.AtomicLong": parse_value,
    # Collections
    "java.util.ArrayDeque": parse_array_deque,
    "java.util.ArrayList": parse_array_list,
    "java.util.Arrays$ArrayList": parse_arrays_list,
    "java.util.CollSer": parse_immutable_collection,
    "java.util.Collections$EmptyList": parse_empty_collection,
    "java.util.Collections$EmptySet": parse_empty_collection,
    "java.util.Collections$SingletonList": parse_singleton,
    "java.util.Collections$SingletonSet": parse_singleton,
    "java.util.Collections$SynchronizedCollection": parse_wrapped_collection,
    "java.util.Collections$SynchronizedList": parse_wrapped_collection,
    "java.util.Collections$SynchronizedNavigableSet": parse_wrapped_collection,
    "java.util.Collections$SynchronizedSet": parse_wrapped_collection,
    "java.util.Collections$SynchronizedSortedSet": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableCollection": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableList": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableNavigableSet": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableNavigableSet$EmptyNavigableSet": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableSequencedCollection": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableSequencedSet": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableSet": parse_wrapped_collection,
    "java.util.Collections$UnmodifiableSortedSet": parse_wrapped_collection,
    "java.util.HashSet": parse_hash_set,
    "java.util.LinkedHashSet": parse_hash_set,
    "java.util.LinkedList": parse_linked_list,
    "java.util.Stack": parse_vector,
    "java.util.TreeSet": parse_tree_set,
    "java.util.Vector": parse_vector,
    # Maps
    "java.util.Collections$EmptyMap": parse_empty_map,
    "java.util.Collections$SingletonMap": parse_singleton_map,
    "java.util.Collections$SynchronizedMap": parse_wrapped_map,
    "java.util.Collections$SynchronizedNavigableMap": parse_wrapped_map,
    "java.util.Collections$SynchronizedSortedMap": parse_wrapped_map,
    "java.util.Collections$UnmodifiableMap": parse_wrapped_map,
    "java.util.Collections$UnmodifiableNavigableMap": parse_wrapped_map,
    "java.util.Collections$UnmodifiableNavigableMap$EmptyNavigableMap": parse_wrapped_map,
    "java.util.Collections$UnmodifiableSequencedMap": parse_wrapped_map,
    "java.util.Collections$UnmodifiableSortedMap": parse_wrapped_map,
    "java.util.HashMap": parse_hash_map,
    "java.util.Hashtable": parse_hashtable,
    "java.util.LinkedHashMap": parse_hash_map,
    "java.util.Properties": parse_properties,
    "java.util.TreeMap": parse_tree_map,
    "java.util.concurrent.ConcurrentHashMap": parse_concurrent_hash_map,
    # Date and time
    "java.sql.Date": parse_date,
    "java.sql.Time": parse_date,
    "java.sql.Timestamp": parse_timestamp,
    "java.time.Ser": parse_java_time,
    "java.util.Date": parse_date,
    # Other values
    "java.io.File": parse_file,
    "java.net.URI": parse_uri,
    "java.net.URL": parse_url,
    "java.util.Locale": parse_locale,
    "java.util.UUID": parse_uuid,
}
