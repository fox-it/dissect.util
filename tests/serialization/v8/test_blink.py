from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import pytest

from dissect.util.serialization.v8 import DeserializationError, InvalidDataError, ValueDeserializer
from dissect.util.serialization.v8.host.blink import (
    Blob,
    CryptoKey,
    DOMException,
    DOMFileSystem,
    DOMMatrix,
    DOMPoint,
    DOMQuad,
    DOMRect,
    File,
    FileList,
    FileSystemHandle,
    ImageBitmap,
    ImageData,
    QuotaExceededError,
    WebTransportError,
)
from tests.serialization.v8._utils import path, read

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture

# The values that Chromium stored in IndexedDB, in LevelDB (136) and in SQLite (161)
SOURCES = ["chromium136", "chromium161"]

# The parameters g and a of the transfer function of sRGB
SRGB_TRANSFER = (2.4, 1 / 1.055)


def key_details(key: CryptoKey) -> tuple:
    return key.type, key.extractable, key.algorithm, key.usages


@pytest.mark.parametrize("source", SOURCES)
def test_blink_values(source: str) -> None:
    """Test the Blink objects that Chromium stored in IndexedDB."""
    # IndexedDB stores the content and details of a Blob or File elsewhere, the value has an index to it
    assert read(source, "blob") == Blob(0)
    assert read(source, "file") == File(0)
    assert read(source, "file_list") == FileList([File(0), File(1)])
    assert read(source, "file_system_handles") == {
        "directory": FileSystemHandle("directory", "", 0),
        "file": FileSystemHandle("file", "file.txt", 1),
    }

    assert read(source, "geometry") == {
        "point": DOMPoint(1, 2, 3, 4),
        "point_read_only": DOMPoint(5, 6, 0, 1, read_only=True),
        "rect": DOMRect(1, 2, 3, 4),
        "rect_read_only": DOMRect(-1, -2, 3, 4, read_only=True),
        "quad": DOMQuad(DOMPoint(1, 2, 0, 1), DOMPoint(3, 4, 0, 1), DOMPoint(5, 6, 0, 1), DOMPoint(7, 8, 0, 1)),
        "matrix_2d": DOMMatrix((1, 2, 3, 4, 5, 6)),
        "matrix_3d": DOMMatrix(tuple(range(1, 17)), read_only=True),
    }

    pixels = bytes([255, 0, 0, 255, 0, 255, 0, 128])
    assert read(source, "image_data") == ImageData(2, 1, pixels)
    assert read(source, "image_data_p3") == ImageData(2, 1, pixels, color_space="display-p3")

    bitmap = read(source, "image_bitmap")
    assert (bitmap.width, bitmap.height, bitmap.pixel_format, bitmap.opaque) == (2, 1, "bgra8", False)
    assert bitmap.color_space[:2] == pytest.approx(SRGB_TRANSFER)
    # The pixels in BGRA, premultiplied with alpha
    assert bitmap.data == bytes([0, 0, 255, 255, 0, 128, 0, 128])

    assert read(source, "dom_exception") == DOMException("AbortError", "aborted")

    certificate = read(source, "certificate")
    assert certificate.private_key.startswith("-----BEGIN PRIVATE KEY-----\n")
    assert certificate.certificate.startswith("-----BEGIN CERTIFICATE-----\n")


@pytest.mark.parametrize("source", SOURCES)
def test_blink_crypto_keys(source: str) -> None:
    """Test the CryptoKeys that Chromium stored in IndexedDB."""
    aes = read(source, "crypto_aes")
    assert aes == CryptoKey(
        "secret", True, {"name": "AES-GCM", "length": 128}, ["encrypt", "decrypt"], bytes(range(16))
    )

    hmac = read(source, "crypto_hmac")
    assert key_details(hmac) == (
        "secret",
        False,
        {"name": "HMAC", "length": 256, "hash": {"name": "SHA-384"}},
        ["sign", "verify"],
    )
    assert hmac.key_data == bytes(range(32))

    pbkdf2 = read(source, "crypto_pbkdf2")
    assert pbkdf2 == CryptoKey("secret", False, {"name": "PBKDF2"}, ["deriveBits"], bytes(range(8)))

    ecdsa = read(source, "crypto_ecdsa")
    algorithm = {"name": "ECDSA", "namedCurve": "P-384"}
    assert key_details(ecdsa["privateKey"]) == ("private", True, algorithm, ["sign"])
    assert key_details(ecdsa["publicKey"]) == ("public", True, algorithm, ["verify"])

    rsa = read(source, "crypto_rsa")
    algorithm = {
        "name": "RSA-OAEP",
        "modulusLength": 1024,
        "publicExponent": b"\x01\x00\x01",
        "hash": {"name": "SHA-256"},
    }
    assert key_details(rsa["privateKey"]) == ("private", False, algorithm, ["decrypt"])
    assert key_details(rsa["publicKey"]) == ("public", True, algorithm, ["encrypt"])


def test_blink_chromium161() -> None:
    """Test the Ed25519 key and QuotaExceededError that only Chromium 161 supports."""
    ed25519 = read("chromium161", "crypto_ed25519")
    assert key_details(ed25519["privateKey"]) == ("private", True, {"name": "Ed25519"}, ["sign"])
    assert key_details(ed25519["publicKey"]) == ("public", True, {"name": "Ed25519"}, ["verify"])

    assert read("chromium161", "quota_exceeded_error") == QuotaExceededError("quota", 10, 20)


def test_blink_idb_compressed() -> None:
    """Test an IndexedDB value that LevelDB compressed with Snappy."""
    assert path("chromium136", "compressed").read_bytes()[:3] == b"\xff\x11\x02"
    assert read("chromium136", "compressed") == "compressible " * 10000


def test_blink_idb_blob_wrapped() -> None:
    """Test that an IndexedDB value moved into a Blob raises DeserializationError."""
    assert path("chromium136", "blob_wrapped").read_bytes()[:3] == b"\xff\x11\x01"
    with pytest.raises(DeserializationError) as excinfo:
        read("chromium136", "blob_wrapped")
    assert excinfo.type is DeserializationError


# The vectors of Blink are from third_party/blink/renderer/bindings/*/v8/serialization/*_test.cc
@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # Version 9 of Blink, in which the header of Blink is the header of V8
        (
            "ff093f0023020108c800000000000000",
            ImageData(2, 1, b"\xc8" + bytes(7)),
        ),
        (
            "ff093f00622464383735646663322d343530352d343631622d393866652d3063663663633565616634340a746578742f706c61696e"
            "0c",
            Blob("d875dfc2-4505-461b-98fe-0cf6cc5eaf44", "text/plain", 12),
        ),
        (
            "ff093f0064011d687474705f6578616d706c652e636f6d5f303a50657273697374656e742966696c6573797374656d3a68747470"
            "3a2f2f6578616d706c652e636f6d2f70657273697374656e742f",
            DOMFileSystem("persistent", "http_example.com_0:Persistent", "filesystem:http://example.com/persistent/"),
        ),
        # Version 8 of Blink, with the time of a file in milliseconds
        (
            "ff083f00660470617468046e616d650372656c2466346136656464352d363561642d346463332d623637632d6137373963303266"
            "306661330a746578742f706c61696e018004000000000000d0bf0100",
            File(
                "f4a6edd5-65ad-4dc3-b67c-a779c02f0fa3",
                "path",
                "name",
                "rel",
                "text/plain",
                512,
                datetime(1969, 12, 31, 23, 59, 59, 999750, tzinfo=timezone.utc),
                True,
            ),
        ),
        # The header of Blink with a version as a varint of two bytes
        ("ff9000ff0954", True),
        # Version 17 of Blink, before the DOMQuad had its own tag
        (
            "ff11ff0d5c54000000000000f03f000000000000144000000000000022400000000000002a400000000000000040000000000000"
            "184000000000000024400000000000002c4000000000000008400000000000001c4000000000000026400000000000002e400000"
            "000000001040000000000000204000000000000028400000000000003040",
            DOMQuad(DOMPoint(1, 5, 9, 13), DOMPoint(2, 6, 10, 14), DOMPoint(3, 7, 11, 15), DOMPoint(4, 8, 12, 16)),
        ),
        (
            "ff12ff0d5c230103030200020120c8" + "00" * 31,
            ImageData(2, 1, b"\xc8" + bytes(31), color_space="display-p3", pixel_format="rgba-float32"),
        ),
        # The public key of X25519 of RFC 7748, section 6.1
        (
            "ff14ff0f5c4b081301012c302a300506032b656e032100de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f"
            "882b4f",
            CryptoKey(
                "public",
                True,
                {"name": "X25519"},
                [],
                bytes.fromhex(
                    "302a300506032b656e032100de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
                ),
            ),
        ),
        # Version 21 of Blink, with a trailer after the value
        (
            "ff15fe000000000000001a00000006ff105c5001017800010107a00000000150",
            WebTransportError("x", "session", 7),
        ),
    ],
    ids=[
        "image-data-v9",
        "blob-v9",
        "dom-file-system-v9",
        "file-v8",
        "envelope-v16",
        "dom-quad-v17",
        "image-data-v18",
        "crypto-key-x25519-v20",
        "web-transport-error-v21",
    ],
)
def test_blink_vectors(data: str, expected: Any) -> None:
    """Test the decode vectors of the Blink unit tests."""
    assert ValueDeserializer(bytes.fromhex(data)).read() == expected


def test_blink_vectors_image_bitmap() -> None:
    """Test the ImageBitmap with an orientation from the Blink unit tests."""
    bitmap = ValueDeserializer(
        bytes.fromhex(
            "ff14ff0f5c67070000004033330340000000c0ed54ee3f0000002023b1aa3f0000002072d0b33f000000c0dcb5a43f000000000000"
            "000000000000000000000000000080e8db3f0000000040a6d83f000000000050c23f00000000807acc3f00000000a0f0e63f000000"
            "000008af3f0000000000808c3f0000000000dab83f00000000e0d9e63f0203060004010501080300010104eeaa77ff00"
        )
    ).read()
    assert bitmap == ImageBitmap(
        1,
        1,
        bytes.fromhex("eeaa77ff"),
        bitmap.color_space,
        pixel_format="bgra8",
        opaque=False,
        orientation="bottom-left",
    )
    assert bitmap.color_space[:2] == pytest.approx(SRGB_TRANSFER)


@pytest.mark.parametrize(
    ("data", "exception"),
    [
        ("ff13ff0d5c7801ff0000", InvalidDataError),
        ("ff14ff0f7000", DeserializationError),
    ],
    ids=["dom-exception-invalid-utf8", "shared-object"],
)
def test_blink_invalid(data: str, exception: type[Exception]) -> None:
    """Test that invalid data from the Blink unit tests raises the right exception."""
    with pytest.raises(DeserializationError) as excinfo:
        ValueDeserializer(bytes.fromhex(data)).read()
    assert excinfo.type is exception


@pytest.mark.benchmark
def test_benchmark_blink(benchmark: BenchmarkFixture) -> None:
    """Benchmark the host objects of Blink."""
    data = path("chromium161", "geometry").read_bytes()
    value = benchmark(lambda: ValueDeserializer(data).read())
    assert value["matrix_3d"] == DOMMatrix(tuple(range(1, 17)), read_only=True)
