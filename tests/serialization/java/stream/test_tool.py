from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any

from dissect.util.tools.serialization import java as java_tool
from tests.serialization.java.stream.conftest import stream_path

if TYPE_CHECKING:
    import pytest


def run_tool(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: Any) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["dissect-deserialize-java", *map(str, args)])
    result = java_tool.main()
    return result, capsys.readouterr().out


def test_tool(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Test the output of the dissect-deserialize-java tool."""
    result, output = run_tool(monkeypatch, capsys, stream_path("jdk25", "objects"))
    assert result == 0
    lines = output.splitlines()
    assert lines[:5] == [
        "[0]: <JavaObject testdata.Generate$AllTypes>",
        "    testdata.Generate$AllTypes:",
        "        b: -1",
        "        c: '€'",
        "        d: -0.25",
    ]
    assert lines[lines.index("[3]: <JavaObject testdata.Generate$Node>") :][:4] == [
        "[3]: <JavaObject testdata.Generate$Node>",
        "    testdata.Generate$Node:",
        "        name: 'self'",
        "        next: <JavaObject testdata.Generate$Node> (see above)",
    ]

    result, output = run_tool(monkeypatch, capsys, stream_path("jdk25", "annotated"))
    assert result == 0
    assert output.splitlines() == [
        "[0]: <JavaObject testdata.Generate$Base>",
        "    testdata.Generate$Base:",
        "        x: 1",
        "        name: 'base'",
        "        class annotation:",
        "            [0]: 'codebase Base'",
        "            [1]: BlockData(b'\\x00\\x00\\x00\\x04')",
        "[1]: <JavaObject Proxy(java.lang.Runnable, java.lang.Comparable)>",
        "    java.lang.reflect.Proxy:",
        "        h: <JavaObject testdata.Generate$Handler>",
        "            testdata.Generate$Handler:",
        "                name: 'handler'",
        "                class annotation:",
        "                    [0]: 'codebase Handler'",
        "                    [1]: BlockData(b'\\x00\\x00\\x00\\x07')",
        "        class annotation:",
        "            [0]: 'codebase Proxy'",
        "            [1]: BlockData(b'\\x00\\x00\\x00\\x05')",
        "    <JavaClassDesc Proxy(java.lang.Runnable, java.lang.Comparable)>:",
        "        class annotation:",
        "            [0]: BlockData(b'\\x00\\x05proxy')",
    ]

    result, output = run_tool(monkeypatch, capsys, stream_path("jdk25", "time"))
    assert result == 0
    assert output.splitlines()[:2] == ["[0]: 2023-11-14 22:13:20.123000+00:00", "[1]: 1969-12-31 23:59:59+00:00"]


def test_tool_raw(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Test the output of the tool with --raw, without class converters."""
    result, output = run_tool(monkeypatch, capsys, "--raw", stream_path("jdk25", "maps"))
    assert result == 0
    assert output.splitlines()[:4] == [
        "[0]: <JavaObject java.util.HashMap>",
        "    java.util.HashMap:",
        "        loadFactor: 0.75",
        "        threshold: 12",
    ]


def test_tool_errors(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Test the output and exit code of the tool for streams with errors."""
    result, output = run_tool(monkeypatch, capsys, stream_path("jdk25", "exception"))
    assert result == 0
    lines = output.splitlines()
    assert lines[:2] == [
        (
            "[0]: WriteAbortedError: Writing aborted: java.io.NotSerializableException: "
            "testdata.Generate$NotSerializableThing"
        ),
        "    exception: <JavaObject java.io.NotSerializableException>",
    ]
    assert lines[-1] == "[3]: 'end'"

    result, output = run_tool(monkeypatch, capsys, stream_path("jdk25", "protocol1"))
    assert result == 1
    assert output.splitlines()[-1].startswith("ObjectStreamError: Unable to read the external data of class")
