from __future__ import annotations

from typing import Any

from dissect.util.exceptions import Error


class ObjectStreamError(Error, ValueError):
    """Base class of the errors of reading a Java serialization stream (``java.io.ObjectStreamException``)."""


class StreamCorruptedError(ObjectStreamError):
    """The stream is malformed (``java.io.StreamCorruptedException``)."""


class OptionalDataError(ObjectStreamError):
    """An object was read where the stream has primitive data or the end of custom data
    (``java.io.OptionalDataException``).

    Args:
        length: The number of bytes of primitive data that can be read before the next object.
        eof: Whether the end of the custom data of an object is reached.
    """

    def __init__(self, length: int = 0, eof: bool = False):
        self.length = length
        self.eof = eof
        super().__init__("End of custom data" if eof else f"{length} bytes of primitive data before the next object")


class WriteAbortedError(ObjectStreamError):
    """The writer of the stream failed to write an object (``java.io.WriteAbortedException``).

    When writing an object fails, the writer writes the exception in the stream, and the object is incomplete.

    Args:
        exception: The exception that the writer wrote, usually a :class:`JavaObject` of a
            ``java.io.NotSerializableException``.
    """

    def __init__(self, exception: Any):
        self.exception = exception
        # The class name and message of a JavaObject of a java.lang.Throwable
        description = getattr(exception, "class_name", None) or repr(exception)
        if (message := getattr(exception, "detailMessage", None)) is not None:
            description = f"{description}: {message}"
        super().__init__(f"Writing aborted: {description}")
