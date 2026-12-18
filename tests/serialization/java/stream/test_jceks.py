from __future__ import annotations

import hashlib
import struct
from typing import BinaryIO

import pytest

from dissect.util.serialization.java.stream import JavaObject, ObjectInputStream
from tests._utils import absolute_path
from tests.serialization.java.stream.conftest import JDKS, open_stream

# The password that tests/_tools/serialization/java/stream/generate_jceks.sh creates the keystores with
PASSWORD = "changeit"  # noqa: S105


def read_struct(fh: BinaryIO, fmt: str) -> tuple:
    return struct.unpack(fmt, fh.read(struct.calcsize(fmt)))


def read_utf(fh: BinaryIO) -> str:
    return fh.read(*read_struct(fh, ">H")).decode()


def read_data(fh: BinaryIO) -> bytes:
    return fh.read(*read_struct(fh, ">I"))


@pytest.mark.parametrize("jdk", JDKS)
def test_jceks(jdk: str) -> None:
    """Test reading the secret keys of a JCEKS keystore, which are serialized objects in between other data."""
    with absolute_path(f"_data/serialization/java/stream/{jdk}/keystore.jceks").open("rb") as fh:
        magic, version, count = read_struct(fh, ">III")
        assert magic == 0xCECECECE
        assert version == 2

        entries = {}
        for _ in range(count):
            (tag,) = read_struct(fh, ">I")
            alias = read_utf(fh)
            read_struct(fh, ">Q")  # Creation date

            if tag == 1:
                # A private key and its certificate chain, which aren't serialized objects
                entries[alias] = read_data(fh)
                for _ in range(*read_struct(fh, ">I")):
                    assert read_utf(fh) == "X.509"
                    read_data(fh)
            else:
                # A secret key, in a stream of its own
                assert tag == 3
                entries[alias] = ObjectInputStream(fh).read_object()

        # The keystore ends with a digest, so every stream is read up to its last byte
        size = fh.tell()
        digest = fh.read()
        fh.seek(0)
        data = PASSWORD.encode("utf-16-be") + b"Mighty Aphrodite" + fh.read(size)
        assert digest == hashlib.sha1(data).digest()  # noqa: S324

    assert sorted(entries) == ["aes", "hmac", "rsa"]
    assert isinstance(entries["rsa"], bytes)

    for alias, size in (("aes", 160), ("hmac", 168)):
        key = entries[alias]
        assert isinstance(key, JavaObject)
        assert [desc.name for desc in key.classdesc.hierarchy()] == [
            "javax.crypto.SealedObject",
            "com.sun.crypto.provider.SealedObjectForKeyProtector",
        ]
        assert key.sealAlg == "PBEWithMD5AndTripleDES"
        assert key.paramsAlg == "PBEWithMD5AndTripleDES"
        # DER encoded parameters of the encryption: a salt of 8 bytes and the number of iterations
        assert key.encodedParams[:4] == b"\x30\x0f\x04\x08"
        assert key.encodedParams[12:] == b"\x02\x03" + (200000).to_bytes(3, "big")
        # The encrypted key, which is a serialized object too (see test_secret_keys)
        assert len(key.encryptedContent) == size


@pytest.mark.parametrize("jdk", JDKS)
def test_secret_keys(jdk: str) -> None:
    """Test reading the objects that the secret keys of a JCEKS keystore contain after decryption."""
    with open_stream(jdk, "secretkeys") as stream:
        aes, hmac = stream

    for key, algorithm in ((aes, "AES"), (hmac, "HmacSHA256")):
        assert isinstance(key, JavaObject)
        assert key.class_name == "javax.crypto.spec.SecretKeySpec"
        assert key.items() == [("algorithm", algorithm), ("key", bytes(range(32)))]
