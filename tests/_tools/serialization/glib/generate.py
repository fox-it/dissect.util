from __future__ import annotations

import re

from gi.repository import GLib

VALUES = [
    # All numbers, that are aligned to their size
    ("(bynqiuxthd)", (True, 255, -2, 65534, -3, 4294967293, -4, 18446744073709551612, -5, -1.5)),
    # The end offsets of the first two strings are in reverse order
    ("(sog)", ("héllo", "/org/gnome/keyring", "a{sv}")),
    # Tuples with a fixed size are padded to their alignment
    ("a(iy)", [(96, 112), (648, 247)]),
    # Tuples without a fixed size are padded in between
    ("a(si)", [("hi", -2), ("bye", -1)]),
    ("aay", [b"", b"\x00\x01", b""]),
    # Only an empty value without a fixed size differs from nothing by its zero byte
    ("(mimimsmsms)", (None, 5, None, "", "x")),
    (
        "a{sv}",
        {
            "array": GLib.Variant("aq", [1, 2]),
            "nested": GLib.Variant("v", GLib.Variant("(yt)", (1, 2))),
            "empty": GLib.Variant("()", ()),
        },
    ),
    # Larger containers have larger offsets
    ("as", ["x" * 300, "y"]),
    ("as", ["x" * 70000, "y"]),
]

print("GLib", GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION)
for type_string, value in VALUES:
    variant = GLib.Variant(type_string, value)
    print()
    print(type_string)
    for endian, serialized in (("<", variant), (">", variant.byteswap())):
        data = serialized.get_data_as_bytes().get_data().hex()
        print(endian, re.sub(r"(78){100,}", lambda match: f"<{len(match[0]) // 2} times x>", data))
