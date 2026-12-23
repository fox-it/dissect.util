from __future__ import annotations

from typing import Any

import pytest

from dissect.util.serialization.glib import GVariant


# The data is serialized by GLib 2.90.1, see tests/_tools/serialization/glib/generate.sh
@pytest.mark.parametrize(
    ("type_string", "little", "big", "expected"),
    [
        pytest.param(
            "(bynqiuxthd)",
            "01fffefffeff0000fdfffffffdfffffffcfffffffffffffffcfffffffffffffffbffffff00000000000000000000f8bf",
            "01fffffefffe0000fffffffdfffffffdfffffffffffffffcfffffffffffffffcfffffffb00000000bff8000000000000",
            (True, 255, -2, 65534, -3, 4294967293, -4, 18446744073709551612, -5, -1.5),
            id="numbers",
        ),
        pytest.param(
            "(sog)",
            "68c3a96c6c6f002f6f72672f676e6f6d652f6b657972696e6700617b73767d001a07",
            "68c3a96c6c6f002f6f72672f676e6f6d652f6b657972696e6700617b73767d001a07",
            ("héllo", "/org/gnome/keyring", "a{sv}"),
            id="strings",
        ),
        pytest.param(
            "a(iy)",
            "600000007000000088020000f7000000",
            "000000607000000000000288f7000000",
            [(96, 112), (648, 247)],
            id="array of a fixed size type",
        ),
        pytest.param(
            "a(si)",
            "68690000feffffff0300000062796500ffffffff040915",
            "68690000fffffffe0300000062796500ffffffff040915",
            [("hi", -2), ("bye", -1)],
            id="array of a variable size type",
        ),
        pytest.param("aay", "0001000202", "0001000202", [b"", b"\x00\x01", b""], id="bytes"),
        pytest.param(
            "(mimimsmsms)",
            "05000000000078000006040400",
            "00000005000078000006040400",
            (None, 5, None, "", "x"),
            id="maybe",
        ),
        pytest.param(
            "a{sv}",
            "617272617900000001000200006171066e65737465640000010000000000000002000000000000000028797429007607656d70747900"
            "0000000028290610303d",
            "617272617900000000010002006171066e65737465640000010000000000000000000000000000020028797429007607656d70747900"
            "0000000028290610303d",
            {"array": [1, 2], "nested": (1, 2), "empty": ()},
            id="variants",
        ),
        pytest.param(
            "as", "78" * 300 + "0079002d012f01", "78" * 300 + "0079002d012f01", ["x" * 300, "y"], id="2 byte offsets"
        ),
        pytest.param(
            "as",
            "78" * 70000 + "0079007111010073110100",
            "78" * 70000 + "0079007111010073110100",
            ["x" * 70000, "y"],
            id="4 byte offsets",
        ),
    ],
)
def test_gvariant(type_string: str, little: str, big: str, expected: Any) -> None:
    """Test unpacking values of all types, in both byte orders."""
    assert GVariant(type_string, bytes.fromhex(little)).unpack() == expected
    assert GVariant(type_string, bytes.fromhex(big), endian=">").unpack() == expected


def test_gvariant_invalid_utf8() -> None:
    """Test that a string keeps bytes that are not valid UTF-8."""
    assert GVariant("s", b"\xffoo\x00").unpack() == "\udcffoo"


# Most of these are examples of the specification, for which GLib returns a default value
@pytest.mark.parametrize(
    ("type_string", "data"),
    [
        pytest.param("i", b"\x07\x33\x90", id="number of the wrong size"),
        pytest.param("a(yy)", b"\x03\x04\x05\x06\x07", id="array of the wrong size"),
        pytest.param("mi", b"\x33\x44\x55\x66\x77\x88", id="maybe of the wrong size"),
        pytest.param("s", b"foo\x00bar", id="string without a terminator"),
        pytest.param("s", b"foo\x00bar\x00", id="string with an embedded terminator"),
        pytest.param("as", b"hello world\x00\x0b\x0c", id="array element that ends too early"),
        pytest.param("as", b"foo\x00\x05", id="array offsets outside of the data"),
        pytest.param("(ss)", b"foo\x00\x06", id="tuple offset outside of the data"),
        pytest.param("v", b"foo", id="variant without a type"),
        pytest.param("v", b"foo\x00(s", id="variant of an invalid type"),
        pytest.param("v", b"\x05\x00y" + b"\x00v" * 127, id="variants nested too deep"),
    ],
)
def test_gvariant_invalid_data(type_string: str, data: bytes) -> None:
    """Test that data that is not valid for the type raises an error."""
    with pytest.raises(ValueError, match="GVariant"):
        GVariant(type_string, data).unpack()


@pytest.mark.parametrize("type_string", ["", "z", "ii", "(i", "a", "{vs}", "{sii}", "a" * 200 + "i"])
def test_gvariant_invalid_type(type_string: str) -> None:
    """Test that an invalid type string raises an error."""
    with pytest.raises(ValueError, match="GVariant type string"):
        GVariant(type_string, b"")
