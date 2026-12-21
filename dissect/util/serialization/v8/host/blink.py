from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from dissect.util.serialization.v8.exception import DeserializationError, InvalidDataError
from dissect.util.ts import from_unix_ms

if TYPE_CHECKING:
    from collections.abc import Callable
    from datetime import datetime

    from dissect.util.serialization.v8.v8 import ValueDeserializer


@dataclass
class Blob:
    """A ``Blob``, of which the content is stored outside of the value.

    Args:
        reference: The index of the Blob in the Blobs of the value, such as the Blobs of a value of IndexedDB, or a
            string with that index or the UUID of the Blob in older versions.
        type: The MIME type, if it is stored in the value.
        size: The size in bytes, if it is stored in the value.
    """

    reference: int | str
    type: str | None = None
    size: int | None = None


@dataclass
class File:
    """A ``File``, of which the content is stored outside of the value.

    Values of IndexedDB only have the ``reference``, the other details are stored with the Blob of the file.

    Args:
        reference: The index of the file in the Blobs of the value, or a string with that index or the UUID of the Blob.
        path: The path of the file on disk, or an empty string if the file has none.
        name: The name of the file.
        relative_path: The path of the file relative to the directory that the user selected.
        type: The MIME type.
        size: The size in bytes, if it is known.
        last_modified: When the file was last modified, if it is known.
        user_visible: Whether the user selected the file.
    """

    reference: int | str
    path: str | None = None
    name: str | None = None
    relative_path: str | None = None
    type: str | None = None
    size: int | None = None
    last_modified: datetime | float | None = None
    user_visible: bool | None = None


class FileList(list):
    """A ``FileList``, as a list of :class:`File`."""

    def __repr__(self) -> str:
        return f"FileList({list.__repr__(self)})"


@dataclass
class ImageData:
    """An ``ImageData``, the pixels of a canvas.

    Args:
        width: The width in pixels.
        height: The height in pixels.
        data: The pixels, in ``pixel_format``.
        color_space: The color space, such as ``"srgb"``.
        pixel_format: The format of the pixels, such as ``"rgba-unorm8"``.
    """

    width: int
    height: int
    data: bytes = field(repr=False)
    color_space: str = "srgb"
    pixel_format: str = "rgba-unorm8"


@dataclass
class ImageBitmap:
    """An ``ImageBitmap``.

    Args:
        width: The width in pixels.
        height: The height in pixels.
        data: The pixels, in ``pixel_format``.
        color_space: The color space, such as ``"srgb"``, or a tuple of 7 parameters of the transfer function and the 9
            values of the matrix to the XYZ D50 color space.
        pixel_format: The format of the pixels, such as ``"rgba8"``. Before version 18 of Blink, the format was
            ``"native8-legacy"``: RGBA on Android and BGRA on other platforms.
        opaque: Whether the image is known to be opaque.
        premultiplied: Whether the color values are premultiplied by the alpha value.
        origin_clean: Whether the image is not tainted by content of another origin.
        orientation: The orientation, such as ``"top-left"``.
    """

    width: int
    height: int
    data: bytes = field(repr=False)
    color_space: str | tuple[float, ...] = "srgb"
    pixel_format: str = "native8-legacy"
    opaque: bool = True
    premultiplied: bool = True
    origin_clean: bool = True
    orientation: str = "top-left"


@dataclass
class DOMPoint:
    """A ``DOMPoint`` or ``DOMPointReadOnly``."""

    x: float
    y: float
    z: float
    w: float
    read_only: bool = False


@dataclass
class DOMRect:
    """A ``DOMRect`` or ``DOMRectReadOnly``."""

    x: float
    y: float
    width: float
    height: float
    read_only: bool = False


@dataclass
class DOMQuad:
    """A ``DOMQuad``."""

    p1: DOMPoint
    p2: DOMPoint
    p3: DOMPoint
    p4: DOMPoint


@dataclass
class DOMMatrix:
    """A ``DOMMatrix`` or ``DOMMatrixReadOnly``.

    Args:
        values: The 6 values ``a`` to ``f`` of a 2D matrix, or the 16 values ``m11`` to ``m44`` of a 3D matrix.
        read_only: Whether the matrix is a ``DOMMatrixReadOnly``.
    """

    values: tuple[float, ...]
    read_only: bool = False

    @property
    def is_2d(self) -> bool:
        return len(self.values) == 6


@dataclass
class DOMException:
    """A ``DOMException``, such as an ``AbortError``."""

    name: str
    message: str


@dataclass
class QuotaExceededError:
    """A ``QuotaExceededError``.

    Args:
        message: The message.
        quota: The quota, if it is known.
        requested: The amount that was requested, if it is known.
    """

    message: str
    quota: float | None = None
    requested: float | None = None


@dataclass
class WebTransportError:
    """A ``WebTransportError``.

    Args:
        message: The message.
        source: Whether the error came from a ``"stream"`` or the ``"session"``.
        stream_error_code: The error code of the stream, if it is known.
    """

    message: str
    source: str
    stream_error_code: int | None = None


@dataclass
class DOMFileSystem:
    """A file system of the deprecated File and Directory Entries API.

    Args:
        type: The type, such as ``"persistent"``.
        name: The name.
        root_url: The URL of the root directory.
    """

    type: str
    name: str
    root_url: str


@dataclass
class FileSystemHandle:
    """A ``FileSystemFileHandle`` or ``FileSystemDirectoryHandle`` of the File System Access API.

    Args:
        kind: ``"file"`` or ``"directory"``.
        name: The name of the file or directory.
        reference: The index of the token of the handle, which is stored outside of the value.
    """

    kind: str
    name: str
    reference: int


@dataclass
class RTCCertificate:
    """An ``RTCCertificate``, with its private key and certificate in PEM format."""

    private_key: str = field(repr=False)
    certificate: str


@dataclass
class CryptoKey:
    """A ``CryptoKey`` of the Web Cryptography API.

    Args:
        type: ``"secret"``, ``"public"`` or ``"private"``.
        extractable: Whether the key can be exported.
        algorithm: The algorithm and its parameters, as the ``algorithm`` property in JavaScript, such as
            ``{"name": "AES-GCM", "length": 256}``.
        usages: What the key can be used for, such as ``["encrypt", "decrypt"]``.
        key_data: The key, raw for secret keys, in SPKI format for public keys and in PKCS #8 format for private keys.
    """

    type: str
    extractable: bool
    algorithm: dict[str, Any]
    usages: list[str]
    key_data: bytes = field(repr=False)


TRANSFER_TAGS = {
    ord("M"): "MessagePort",
    ord("h"): "MojoHandle",
    ord("G"): "transferred ImageBitmap",
    ord("J"): "transferred ElementImage",
    ord("H"): "transferred OffscreenCanvas",
    ord("r"): "transferred ReadableStream",
    ord("m"): "transferred TransformStream",
    ord("w"): "transferred WritableStream",
    ord("s"): "transferred MediaStreamTrack",
    ord("A"): "RTCEncodedAudioFrame",
    ord("V"): "RTCEncodedVideoFrame",
    ord("p"): "transferred RTCDataChannel",
    ord("a"): "AudioData",
    ord("v"): "VideoFrame",
    ord("y"): "EncodedAudioChunk",
    ord("z"): "EncodedVideoChunk",
    ord("c"): "CropTarget",
    ord("D"): "RestrictionTarget",
    ord("S"): "MediaSourceHandle",
    ord("C"): "FencedFrameConfig",
}
"""Tags of objects that Blink only serializes for messages, which refer to data that is not part of the value"""

COLOR_SPACES = (
    "srgb",  # The legacy color space, which is read as sRGB
    "srgb",
    "rec2020",
    "display-p3",
    "rec2100-hlg",
    "rec2100-pq",
    "srgb-linear",
    "rec2100-linear",
    "display-p3-linear",
)
CANVAS_PIXEL_FORMATS = ("native8-legacy", "f16", "rgba8", "bgra8", "rgbx8")
IMAGE_DATA_PIXEL_FORMATS = ("rgba-unorm8", "rgba-float16", "rgba-float32")
ORIENTATIONS = (
    "top-left",
    "top-right",
    "bottom-right",
    "bottom-left",
    "left-top",
    "right-top",
    "right-bottom",
    "left-bottom",
)
FILE_SYSTEM_TYPES = ("temporary", "persistent", "isolated", "external")

IMAGE_END = 0
IMAGE_PREDEFINED_COLOR_SPACE = 1
IMAGE_CANVAS_PIXEL_FORMAT = 2
IMAGE_IMAGE_DATA_PIXEL_FORMAT = 3
IMAGE_ORIGIN_CLEAN = 4
IMAGE_IS_PREMULTIPLIED = 5
IMAGE_CANVAS_OPACITY_MODE = 6
IMAGE_PARAMETRIC_COLOR_SPACE = 7
IMAGE_ORIENTATION = 8

CRYPTO_ALGORITHMS = {
    1: "AES-CBC",
    2: "HMAC",
    3: "RSASSA-PKCS1-v1_5",
    5: "SHA-1",
    6: "SHA-256",
    7: "SHA-384",
    8: "SHA-512",
    9: "AES-GCM",
    10: "RSA-OAEP",
    11: "AES-CTR",
    12: "AES-KW",
    13: "RSA-PSS",
    14: "ECDSA",
    15: "ECDH",
    16: "HKDF",
    17: "PBKDF2",
    18: "Ed25519",
    19: "X25519",
    20: "ChaCha20-Poly1305",
    21: "ML-DSA-44",
    22: "ML-DSA-65",
    23: "ML-DSA-87",
    24: "ML-KEM-768",
    25: "ML-KEM-1024",
    26: "MLKEM768-X25519",
}
CRYPTO_KEY_TYPES = {1: "public", 2: "private", 3: "secret"}
CRYPTO_NAMED_CURVES = {1: "P-256", 2: "P-384", 3: "P-521"}
CRYPTO_EXTRACTABLE = 0x1
CRYPTO_USAGES = (
    (1 << 1, "encrypt"),
    (1 << 2, "decrypt"),
    (1 << 3, "sign"),
    (1 << 4, "verify"),
    (1 << 5, "deriveKey"),
    (1 << 6, "wrapKey"),
    (1 << 7, "unwrapKey"),
    (1 << 8, "deriveBits"),
    (1 << 9, "encapsulateKey"),
    (1 << 10, "encapsulateBits"),
    (1 << 11, "decapsulateKey"),
    (1 << 12, "decapsulateBits"),
)

CRYPTO_AES_KEY = 1
CRYPTO_HMAC_KEY = 2
CRYPTO_RSA_HASHED_KEY = 4
CRYPTO_EC_KEY = 5
CRYPTO_NO_PARAMS_KEY = 6
CRYPTO_ED25519_KEY = 7
CRYPTO_X25519_KEY = 8
CRYPTO_NO_PARAMS_WITH_KEY_TYPE_KEY = 9


def read_blink_host_object(deserializer: ValueDeserializer) -> Any:
    """Read a host object of Blink, the objects of the web platform that V8 doesn't know, such as ``File``.

    Reads the objects that Chromium can store, such as in IndexedDB. Objects that Chromium only serializes to send
    them to another context, such as a ``MessagePort``, refer to data outside of the value, so they can't be read.

    Raises:
        DeserializationError: If the object can't be read.
        InvalidDataError: If the object is malformed.

    References:
        - https://github.com/chromium/chromium/blob/main/third_party/blink/renderer/bindings/core/v8/serialization/v8_script_value_deserializer.cc
        - https://github.com/chromium/chromium/blob/main/third_party/blink/renderer/bindings/modules/v8/serialization/v8_script_value_deserializer_for_modules.cc
    """
    tag = deserializer._read_tag()
    if (parser := _PARSERS.get(tag)) is not None:
        return parser(_BlinkReader(deserializer))
    if tag in TRANSFER_TAGS:
        raise DeserializationError(f"Unable to read a {TRANSFER_TAGS[tag]}: it refers to data outside of the value")
    raise InvalidDataError(f"Unknown tag of a host object of Blink: 0x{tag:02x}")


class _BlinkReader:
    """The reading methods of the deserializer of Blink."""

    def __init__(self, deserializer: ValueDeserializer):
        self.deserializer = deserializer
        self.version = deserializer.blink_version or deserializer.version
        self.uint32 = deserializer.read_uint32
        self.uint64 = deserializer.read_uint64
        self.double = deserializer.read_double
        self.raw_bytes = deserializer.read_raw_bytes

    def string(self) -> str:
        # Blink rejects a string that isn't valid UTF-8, unlike V8
        data = self.raw_bytes(self.uint32())
        try:
            return data.decode()
        except UnicodeDecodeError as e:
            raise InvalidDataError(f"Invalid UTF-8 string: {e}")

    def byte(self) -> int:
        return self.raw_bytes(1)[0]

    def boolean(self) -> bool:
        if (value := self.uint32()) > 1:
            raise InvalidDataError(f"Invalid boolean: {value}")
        return bool(value)

    def enum(self, names: tuple[str, ...] | dict[int, str], kind: str) -> str:
        value = self.uint32()
        try:
            return names[value]
        except (IndexError, KeyError):
            raise InvalidDataError(f"Invalid {kind}: {value}")

    def doubles(self, count: int) -> tuple[float, ...]:
        return tuple(self.double() for _ in range(count))

    def require_version(self, version: int, name: str) -> None:
        if self.version < version:
            raise DeserializationError(f"Unable to read a {name} of version {self.version}")


def _read_blob(r: _BlinkReader) -> Blob:
    r.require_version(3, "Blob")
    return Blob(r.string(), r.string(), r.uint64())


def _read_blob_index(r: _BlinkReader) -> Blob:
    r.require_version(6, "Blob")
    return Blob(r.uint32())


def _read_file(r: _BlinkReader) -> File:
    r.require_version(3, "File")
    path = r.string()
    name = relative_path = None
    if r.version >= 4:
        name = r.string()
        relative_path = r.string()
    reference = r.string()
    file = File(reference, path, name, relative_path, r.string())

    # Whether the size and modification time are known, which versions before 4 don't store
    if r.version >= 4 and r.uint32():
        file.size = r.uint64()
        last_modified = r.double()
        if r.version < 8:
            # Seconds instead of milliseconds
            last_modified *= 1000
        try:
            file.last_modified = from_unix_ms(last_modified)
        except (OverflowError, ValueError):
            # Unknown (NaN), or outside of the range of datetime
            file.last_modified = None if last_modified != last_modified else last_modified
    if r.version >= 7:
        file.user_visible = bool(r.uint32())
    return file


def _read_file_index(r: _BlinkReader) -> File:
    r.require_version(6, "File")
    return File(r.uint32())


def _read_file_list(read_file: Callable[[_BlinkReader], File]) -> Callable[[_BlinkReader], FileList]:
    def read(r: _BlinkReader) -> FileList:
        length = r.uint32()
        return FileList(read_file(r) for _ in range(length))

    return read


def _read_image_bitmap(r: _BlinkReader) -> ImageBitmap:
    bitmap = ImageBitmap(0, 0, b"")
    if r.version >= 18:
        while (tag := r.uint32()) != IMAGE_END:
            if tag == IMAGE_PREDEFINED_COLOR_SPACE:
                # Only used if there is no parametric color space
                color_space = r.enum(COLOR_SPACES, "color space")
                if not isinstance(bitmap.color_space, tuple):
                    bitmap.color_space = color_space
            elif tag == IMAGE_PARAMETRIC_COLOR_SPACE:
                bitmap.color_space = r.doubles(16)
            elif tag == IMAGE_CANVAS_PIXEL_FORMAT:
                bitmap.pixel_format = r.enum(CANVAS_PIXEL_FORMATS, "pixel format")
            elif tag == IMAGE_CANVAS_OPACITY_MODE:
                bitmap.opaque = r.enum(("non-opaque", "opaque"), "opacity mode") == "opaque"
            elif tag == IMAGE_ORIGIN_CLEAN:
                bitmap.origin_clean = r.boolean()
            elif tag == IMAGE_IS_PREMULTIPLIED:
                bitmap.premultiplied = r.boolean()
            elif tag == IMAGE_ORIENTATION:
                bitmap.orientation = r.enum(ORIENTATIONS, "orientation")
            else:
                raise InvalidDataError(f"Invalid tag of an ImageBitmap: {tag}")
    else:
        bitmap.origin_clean = r.boolean()
        bitmap.premultiplied = r.boolean()

    bitmap.width = r.uint32()
    bitmap.height = r.uint32()
    bitmap.data = r.raw_bytes(r.uint32())
    return bitmap


def _read_image_data(r: _BlinkReader) -> ImageData:
    image = ImageData(0, 0, b"")
    if r.version >= 18:
        while (tag := r.uint32()) != IMAGE_END:
            if tag == IMAGE_PREDEFINED_COLOR_SPACE:
                image.color_space = r.enum(COLOR_SPACES, "color space")
            elif tag == IMAGE_IMAGE_DATA_PIXEL_FORMAT:
                image.pixel_format = r.enum(IMAGE_DATA_PIXEL_FORMATS, "pixel format")
            else:
                raise InvalidDataError(f"Invalid tag of an ImageData: {tag}")

    image.width = r.uint32()
    image.height = r.uint32()
    image.data = r.raw_bytes(r.uint64())
    return image


def _read_dom_point(read_only: bool) -> Callable[[_BlinkReader], DOMPoint]:
    return lambda r: DOMPoint(*r.doubles(4), read_only)


def _read_dom_rect(read_only: bool) -> Callable[[_BlinkReader], DOMRect]:
    return lambda r: DOMRect(*r.doubles(4), read_only)


def _read_dom_quad(r: _BlinkReader) -> DOMQuad:
    return DOMQuad(*(DOMPoint(*r.doubles(4)) for _ in range(4)))


def _read_dom_matrix(size: int, read_only: bool) -> Callable[[_BlinkReader], DOMMatrix]:
    return lambda r: DOMMatrix(r.doubles(size), read_only)


def _read_dom_exception(r: _BlinkReader) -> DOMException:
    name = r.string()
    message = r.string()
    r.string()  # The stack, which is not used yet
    return DOMException(name, message)


def _read_quota_exceeded_error(r: _BlinkReader) -> QuotaExceededError:
    message = r.string()
    r.string()  # The stack, which is not used yet
    has_quota = r.uint32()
    quota = r.double()
    has_requested = r.uint32()
    requested = r.double()
    return QuotaExceededError(message, quota if has_quota else None, requested if has_requested else None)


def _read_web_transport_error(r: _BlinkReader) -> WebTransportError:
    if (version := r.uint32()) != 1:
        raise DeserializationError(f"Unsupported version of a WebTransportError: {version}")
    message = r.string()
    r.string()  # The stack, which is not used yet
    source = r.enum(("stream", "session"), "source of a WebTransportError")
    has_code = r.boolean()
    code = r.uint32()
    return WebTransportError(message, source, code if has_code else None)


def _read_dom_file_system(r: _BlinkReader) -> DOMFileSystem:
    return DOMFileSystem(r.enum(FILE_SYSTEM_TYPES, "file system type"), r.string(), r.string())


def _read_file_system_handle(kind: str) -> Callable[[_BlinkReader], FileSystemHandle]:
    return lambda r: FileSystemHandle(kind, r.string(), r.uint32())


def _read_rtc_certificate(r: _BlinkReader) -> RTCCertificate:
    return RTCCertificate(r.string(), r.string())


def _read_crypto_key(r: _BlinkReader) -> CryptoKey:
    def algorithm() -> str:
        return r.enum(CRYPTO_ALGORITHMS, "algorithm")

    def key_type() -> str:
        return r.enum(CRYPTO_KEY_TYPES, "key type")

    sub_tag = r.byte()
    params: dict[str, Any]
    if sub_tag == CRYPTO_AES_KEY:
        params = {"name": algorithm(), "length": r.uint32() * 8}
        type_ = "secret"
    elif sub_tag == CRYPTO_HMAC_KEY:
        length = r.uint32() * 8
        params = {"name": "HMAC", "length": length, "hash": {"name": algorithm()}}
        type_ = "secret"
    elif sub_tag == CRYPTO_RSA_HASHED_KEY:
        params = {"name": algorithm()}
        type_ = key_type()
        params["modulusLength"] = r.uint32()
        params["publicExponent"] = r.raw_bytes(r.uint32())
        params["hash"] = {"name": algorithm()}
    elif sub_tag == CRYPTO_EC_KEY:
        params = {"name": algorithm()}
        type_ = key_type()
        params["namedCurve"] = r.enum(CRYPTO_NAMED_CURVES, "named curve")
    elif sub_tag in (CRYPTO_ED25519_KEY, CRYPTO_X25519_KEY, CRYPTO_NO_PARAMS_WITH_KEY_TYPE_KEY):
        params = {"name": algorithm()}
        type_ = key_type()
    elif sub_tag == CRYPTO_NO_PARAMS_KEY:
        params = {"name": algorithm()}
        type_ = "secret"
    else:
        raise InvalidDataError(f"Invalid type of a CryptoKey: {sub_tag}")

    raw_usages = r.uint32()
    if raw_usages & ~(CRYPTO_EXTRACTABLE | sum(bit for bit, _ in CRYPTO_USAGES)):
        raise InvalidDataError(f"Invalid usages of a CryptoKey: 0x{raw_usages:x}")
    usages = [name for bit, name in CRYPTO_USAGES if raw_usages & bit]
    key_data = r.raw_bytes(r.uint32())
    return CryptoKey(type_, bool(raw_usages & CRYPTO_EXTRACTABLE), params, usages, key_data)


_PARSERS: dict[int, Callable[[_BlinkReader], Any]] = {
    ord("b"): _read_blob,
    ord("i"): _read_blob_index,
    ord("f"): _read_file,
    ord("e"): _read_file_index,
    ord("l"): _read_file_list(_read_file),
    ord("L"): _read_file_list(_read_file_index),
    ord("g"): _read_image_bitmap,
    ord("#"): _read_image_data,
    ord("Q"): _read_dom_point(read_only=False),
    ord("W"): _read_dom_point(read_only=True),
    ord("E"): _read_dom_rect(read_only=False),
    ord("R"): _read_dom_rect(read_only=True),
    ord("T"): _read_dom_quad,
    ord("I"): _read_dom_matrix(6, read_only=False),
    ord("O"): _read_dom_matrix(6, read_only=True),
    ord("Y"): _read_dom_matrix(16, read_only=False),
    ord("U"): _read_dom_matrix(16, read_only=True),
    ord("x"): _read_dom_exception,
    ord("q"): _read_quota_exceeded_error,
    ord("P"): _read_web_transport_error,
    ord("d"): _read_dom_file_system,
    ord("n"): _read_file_system_handle("file"),
    ord("N"): _read_file_system_handle("directory"),
    ord("k"): _read_rtc_certificate,
    ord("K"): _read_crypto_key,
}
