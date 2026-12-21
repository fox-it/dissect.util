from __future__ import annotations

from dissect.util.exceptions import CorruptDataError, Error


class DeserializationError(Error, ValueError):
    """Base class of the errors of deserializing V8 data, also raised for data that can't be read.

    Such data is valid, but the deserializer can't produce a value from it, such as a value of an unsupported version,
    or a transferred ArrayBuffer whose content is not part of the data.
    """


class InvalidDataError(DeserializationError, CorruptDataError):
    """The data is malformed or truncated."""
