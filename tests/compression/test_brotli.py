from __future__ import annotations

import hashlib
import io
from typing import TYPE_CHECKING
from zlib import crc32

import pytest

from dissect.util.compression import brotli_python
from tests._utils import absolute_path

if TYPE_CHECKING:
    from types import ModuleType

    from pytest_benchmark.fixture import BenchmarkFixture


# All vectors are the output or the test data of other Brotli implementations
PARAMS = (
    ("data", "digest"),
    [
        # From tests/testdata in google/brotli, the first one is an uncompressed meta-block
        pytest.param(
            "0b158054686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f6703",
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
            id="quickfox",
        ),
        pytest.param(
            "21fdff07fc1300f15820907b1fa0ffff807f02200e8b0074ef03c20e00842254ba3aa7b2c18f4b1f317869971cf6c0069c8026da"
            "0034d80657e292818165a5db90cd857ef0143a928553fb2e748497c2d92a5c46a416beba7f61988e2066464fb7219b84a71091e5"
            "d4be0f",
            "3f54e9caa8aa46d5eafde978d92ab5ebff42bac1396327320430c3b02fdcb77a",
            id="zerosukkanooa",
        ),
        # From go/brotli/synth_test.go in google/brotli, the first one uses all transforms of dictionary words
        pytest.param(
            "1b400300000080e3b40d0000075b2631400200e04e1b513e42513e8102513e1104a27ce20b44f9241b10e5938450944fba02513e"
            "690c45f9643920ca271322513ed9118af2c9a258944f4e05a27c722c12e59383a1289ffc8c45f9146e40944f714744f914804894"
            "4f81c844f9148e50944f414945f9149b58944f11ca45f994a340944f994a44f994b348944f59cb44f994b850944f094c45f994cb"
            "58944f19cd45f954d880289fca9b10e5539923a27caa7346944f250f89f2a9f029513ed54026caa762e844f9540da1289fcaa114"
            "e55361a4a27caa8c56944f45128bf2a9526a513e954c2ecaa7dae945f9d44481289fbaa810e5533725a27c6aaa46944fad1589f2"
            "a9c52a513eb55a26caa75eeb44f9d46ca1289fbaad14e553cfa5a27c6abd56944fbd178bf2a9096b513e35632ecaa7d6ec45f934"
            "9b01513e0d6741944f439a10e5d3a83644f934b111513ecd6d45944fe39b11e5d3147744f934cc21513e8d7549944f839e12e5d3"
            "b8b744f934fa31513e0d804d944f73a013e5d334f844f9341342513e4d8751944f53a214e5d3b43845f9343452513e0d8f55944f"
            "23a415e5d3247945f9344f62513e8d9559944fd3a516e5d398b945f9346e72513ecd9d5d944f13a817e5d31cfa45f9b49002513e"
            "eda541944feba910e5d39a3a44f9b4ac12513e6dad45944fbbab11e5d30a7b44f9b4c922513e2db449944f7bad12e5d382bb44f9"
            "b4e732513eadbb4d944f5baf13e5d3f6fb44f9b40543513eedc251944f1bb114e5d3623c45f9b41f53513eadc955944febb215e5"
            "d3da7c45f9b43e63",
            "8748800eed1a80b086036bb4af88e1bfc90bb1cf007a3215c93a003ece4c1959",
            id="AllTransforms4",
        ),
        pytest.param(
            "4ffeff3f00000080e3b40d0000075b2631400200e04e9bf669efff0c8d8c05100000000000384edb000070b065120324a8aaefab"
            "aa7f2416358fac9e3df7f3e30afcff03000078010830313233343536373839414243444546303132333435363738394142434445"
            "463031323334353637383941424344454603",
            "2fefb091c5cdd347760bf91216b1df37eeba98c66b7c609c42ee33baacd05853",
            id="StressReadDistanceExtraBits",
        ),
        pytest.param(
            "a1f81f0000a112820400",
            "ad441fdf9c4c00fd7f153964d7e22e059316cdaae53fb468bacb5d17c311c0a8",
            id="ZeroCostCommand",
        ),
        # From java/org/brotli/integration/fuzz_data.zip in google/brotli, uses the MSB6 context mode
        pytest.param(
            "e203006a844d501235",
            "f3492c7246afb44203a455023ba7e1e14f231e6dbc637e5a0bcfaef87851c3a6",
            id="725ce4c7",
        ),
        # Compressed with the brotli package, has dictionary words in capitals and a match
        pytest.param(
            "1b3c00f88dd4502dbc4d5093233de12c08e22cfbadad05959b5eeb120c38066901cc20c528a8ec40e6c333e5e018fe7a9604",
            "59ce37b560a544b0d4a0fee721d8b2ef538f0c5f57b9e781c3d71190694e9a09",
            id="brotli-case",
        ),
        # Compressed with the brotli package, flushed after the first and the last byte. Has UTF-16 text, dictionary
        # words when the window is full, and an empty meta-block with metadata.
        pytest.param(
            "0000100dd20408601e09e5c6cb2c45be34aed4000a0d5a746b94aacd92872e08b203ef0b003738f114630e28d0309579d201618f"
            "b121dfa29c0790e54bc41d5d41df867cd4b9c3384bf64b9d9c8679dd7b002949cc2674057d6fa449a5bfa5baa1840103",
            "6cfe8bf0785ae38707b7ff3826a44a455d568feb0b71b829ec761b633755a2b3",
            id="brotli-window",
        ),
        # Compressed with the brotli command line tool (--large_window=30), has a match with a distance of 17 MiB
        pytest.param(
            "111effffff01106d1b99e26a3014c553916772f2e72850fd9608192b6c16345b78e5e988bc28ab8d096ed107c63bdeff57f71f02"
            "9391550010002400ca98c30a8067f9fd03d5050002",
            "23cb60ac1b7c53b3e9f7f087e7fe4dfad8cac6abe91f12ed8aded2b1f1eff0a2",
            id="large-window",
        ),
    ],
)

# Larger vectors from tests/testdata in google/brotli, with multiple block types and prefix codes
FILE_PARAMS = (
    ("name", "digest"),
    [
        ("alice29.txt", "7467306ee0feed4971260f3c87421154a05be571d944e9cb021a5713700c38f0"),
        ("compressed_repeated", "9538e078cb2d9493befede2c004dafcfcbf5a3caf0329285e7d4d49b48da0734"),
        ("mapsdatazrh", "bf076e57b5e6a8b648f1f0f1d7815cafcdf36c636ec08a547380b56685458101"),
    ],
)


def _get_stream(name: str) -> bytes:
    for param in PARAMS[1]:
        if param.id == name:
            return bytes.fromhex(param.values[0])
    return absolute_path(f"_data/compression/brotli/{name}.compressed").read_bytes()


@pytest.mark.parametrize(*PARAMS)
def test_brotli_decompress(brotli: ModuleType, data: str, digest: str) -> None:
    assert hashlib.sha256(brotli.decompress(bytes.fromhex(data))).hexdigest() == digest


@pytest.mark.parametrize(*FILE_PARAMS)
def test_brotli_decompress_file(brotli: ModuleType, name: str, digest: str) -> None:
    assert hashlib.sha256(brotli.decompress(_get_stream(name))).hexdigest() == digest


def test_brotli_decompress_position() -> None:
    """Test whether a file-like object is decompressed from its position, and ends up directly after the stream."""
    fh = io.BytesIO(b"\x00" + _get_stream("quickfox") + b"\xff")
    fh.seek(1)

    assert brotli_python.decompress(fh) == b"The quick brown fox jumps over the lazy dog"
    assert fh.read() == b"\xff"


def test_brotli_decompress_trailing_data(brotli: ModuleType) -> None:
    """Test whether anything after the stream is ignored."""
    stream = _get_stream("quickfox")
    assert brotli.decompress(stream + b"\xff") == b"The quick brown fox jumps over the lazy dog"


def test_brotli_decompress_size(brotli: ModuleType) -> None:
    """Test whether decompression stops at any size, also when that is halfway a match or a dictionary word."""
    stream = _get_stream("brotli-case")
    expected = brotli.decompress(stream)

    for size in range(len(expected) + 2):
        assert brotli.decompress(stream, size) == expected[:size]

    # The rest of the stream can be missing, the first 40000 bytes are enough for this size
    stream = _get_stream("alice29.txt")
    assert brotli.decompress(stream[:40000], 100000) == brotli.decompress(stream)[:100000]

    # It can also be invalid, from java/org/brotli/integration/fuzz_data.zip in google/brotli (the start of 754f3842)
    stream = bytes.fromhex("2100100000015a49625000586a6a6a6a6a6a008000804d6a433ddc6a7e6a4b6a6a00")
    assert len(brotli.decompress(stream, 1024)) == 1024

    with pytest.raises(ValueError, match=r"^Invalid Brotli size$"):
        brotli.decompress(stream, -1)


@pytest.mark.parametrize("source_type", [bytes, bytearray, memoryview])
def test_brotli_source_types(brotli: ModuleType, source_type: type) -> None:
    stream = _get_stream("quickfox")
    data = b"The quick brown fox jumps over the lazy dog"

    assert brotli.decompress(source_type(stream)) == data
    assert brotli.decompress(brotli.compress(source_type(data))) == data


@pytest.mark.parametrize(
    ("data", "message"),
    [
        # From go/brotli/synth_test.go in google/brotli
        pytest.param(
            "911000000000001ca76d000038d832890112000077dac82032d401",
            "Invalid Brotli window size",
            id="InvalidWindowBits9",
        ),
        pytest.param(
            "1b030000000080e3b44dffef7ffffc0700b8d306",
            "Invalid Brotli prefix code",
            id="SimplePrefixOutOfRangeSymbols",
        ),
        pytest.param(
            "1b030000000180c37b8058410600e060cb2406480000dc69a3008d00",
            "Invalid Brotli prefix code",
            id="ClClTreeExcess",
        ),
        pytest.param(
            "1b0000d1e101c6e0e206000091b270fefb455888010070b0651203240000eeb41101",
            "Invalid Brotli context map",
            id="InvalidTooLargeContextMap",
        ),
        pytest.param(
            "1b0f0000000080e3b40d0000075b2631400200e04e1b410201420142014201420142011c",
            "Invalid match distance",
            id="NegativeDistance",
        ),
        pytest.param(
            "1b010000000080e3b40d0000075b2631400200e04e1b118602",
            "Invalid match length",
            id="CopyLengthTooLong",
        ),
        pytest.param(
            "1b000000000080e3b40d0000075b2631400200e04e1b4102",
            "Invalid match length",
            id="BaseDictWordTooLong",
        ),
        pytest.param(
            "a14800000000001ca76d000038d832890112000077dae8e0626f4f6066e844380f090d",
            "Invalid Brotli dictionary word length",
            id="InvalidTooFarDist",
        ),
        pytest.param(
            "1b030000000080e3b40d0000075b2631400200e04e1b412d0119",
            "Invalid Brotli dictionary transform",
            id="InvalidTransformType",
        ),
        # From java/org/brotli/integration/fuzz_data.zip in google/brotli
        pytest.param("3a", "Invalid Brotli meta-block header", id="05a79f06"),
        pytest.param("ec400000", "Invalid Brotli meta-block length", id="d2b552c1"),
        pytest.param(
            "2a3bf2212a448d3b21db7d2116442af23b292810db392718a42928f12a44f2ee29703b1618db2944f2214b8d95161800101d53b1"
            "27c0b1b12d05f0",
            "Invalid Brotli prefix code",
            id="73231c65",
        ),
        pytest.param(
            "9f1fbcd52827fc9b528660fb55b4bc5927b11428c1278a2a644fb424c4fda11428c4278a2a2370d0284f64c4a908258427056820"
            "4b123182d101d120cb03213a1a74215028c4845421b422d8e1292838846bd013a9294fc421",
            "Invalid Brotli insert length",
            id="d6b5b93e",
        ),
        pytest.param("32213a13c10469701282203b", "Invalid Brotli padding", id="a3491e5b"),
    ],
)
def test_brotli_decompress_invalid(data: str, message: str) -> None:
    """Test whether invalid input raises an error, instead of resulting in wrong data."""
    # Only the pure Python implementation, as the native implementation has a single message for all of these
    with pytest.raises(ValueError, match=rf"^{message}$"):
        brotli_python.decompress(bytes.fromhex(data))


def test_brotli_decompress_error(brotli: ModuleType) -> None:
    """Test whether both implementations raise an error for a stream that is invalid, or cut off at any point."""
    # From java/org/brotli/integration/fuzz_data.zip in google/brotli (05a79f06)
    with pytest.raises(ValueError, match=r"^Invalid Brotli "):
        brotli.decompress(b"\x3a")

    for name in ("quickfox", "brotli-window"):
        stream = _get_stream(name)
        for length in range(len(stream)):
            with pytest.raises(ValueError, match=r"^Truncated Brotli stream$"):
                brotli.decompress(stream[:length])


def test_brotli_tables() -> None:
    """Test whether the tables match the check values in RFC 7932."""
    words = brotli_python.dictionary.dictionary()
    assert crc32(words) == 0x5136CB04
    assert sum(length << bits for length, bits in enumerate(brotli_python.dictionary.SIZE_BITS) if bits) == len(words)

    transforms = [b"%b\x00%c%b\x00" % transform for transform in brotli_python.dictionary.TRANSFORMS]
    assert crc32(b"".join(transforms)) == 0x3D965F81

    assert crc32(bytes(brotli_python.brotli._UTF8_LAST)) == 0x8E91EFB7
    assert crc32(bytes(brotli_python.brotli._UTF8_SECOND_TO_LAST)) == 0xD01A32F4
    assert crc32(bytes(brotli_python.brotli._SIGNED)) == 0x0DD7A0D6


def test_brotli_dictionary_ferment() -> None:
    """Test whether the case of characters that aren't ASCII is changed in the same way as in other implementations."""
    # From java/org/brotli/dec/TransformTest.java in google/brotli
    word = bytearray("qæप".encode())
    offset = 0
    while offset < len(word):
        offset += brotli_python.dictionary._ferment(word, offset)

    assert word.decode() == "QÆय"


# The decompressed data of these vectors, and the output of the pure Python implementation for it. That output was
# checked with the decoders of the brotli, brotlicffi and cramjam packages.
COMPRESS_PARAMS = (
    ("name", "lgwin", "digest"),
    [
        ("zerosukkanooa", 22, "10c5639c80666da98ea65872c1548ecc3117ca3b0b8f1c45f88269e488f9a0b1"),
        ("ZeroCostCommand", 22, "c7089aa8afedc61a3a2fd1a199c6226ea49b56f7995256098100823b7cd86161"),
        ("alice29.txt", 10, "d0fc7ab8d4ae92d023ae17c98ad37307fae8a068fc3b21d2b10d117a3d08f760"),
        ("alice29.txt", 16, "228c9e3e525e0918f229a3ddea1ac5c55b44eb5c740f4a799579e4f45bc4575d"),
        ("compressed_repeated", 22, "837c215fc4fff22be479920eb6f074119d93fb4c27a18aab77eef9b62a91f9f8"),
    ],
)


@pytest.mark.parametrize(*COMPRESS_PARAMS)
def test_brotli_compress(brotli: ModuleType, name: str, lgwin: int, digest: str) -> None:
    """Test whether compressing and decompressing data results in the original data."""
    data = brotli_python.decompress(_get_stream(name))
    assert brotli.decompress(brotli.compress(data, lgwin=lgwin)) == data

    # Both implementations decompress the output of the other one
    assert brotli_python.decompress(brotli.compress(data, lgwin=lgwin)) == data
    compressed = brotli_python.compress(io.BytesIO(data), lgwin=lgwin)
    assert brotli.decompress(compressed) == data
    assert hashlib.sha256(compressed).hexdigest() == digest


def test_brotli_compress_incompressible(brotli: ModuleType) -> None:
    """Test whether data that can't be compressed is stored as it is, also after the first meta-block."""
    # The window is too small to find the first copy
    data = _get_stream("alice29.txt") * 2
    compressed = brotli.compress(data, lgwin=10)

    assert len(compressed) < len(data) + 16
    assert brotli_python.decompress(compressed) == data


def test_brotli_window_size(brotli: ModuleType) -> None:
    """Test every window size, with a stream that has nothing but its header."""
    # From tests/testdata in google/brotli (empty.compressed)
    streams = ["a101", "b101", "c101", "d101", "e101", "f101", "06", "8101", "33", "35", "37", "39", "3b", "3d", "3f"]
    for lgwin, data in enumerate(streams, 10):
        assert brotli.decompress(bytes.fromhex(data)) == b""
        assert brotli.compress(b"", lgwin=lgwin).hex() == data


def test_brotli_compress_quality(brotli: ModuleType) -> None:
    """Test every quality, which only makes a difference for the native implementation."""
    data = brotli_python.decompress(_get_stream("alice29.txt"), 1000)
    streams = [brotli.compress(data, quality) for quality in range(12)]

    for stream in streams:
        assert len(stream) < len(data)
        assert brotli_python.decompress(stream) == data

    if brotli is brotli_python:
        assert len(set(streams)) == 1
    else:
        assert len(streams[11]) < len(streams[0])


def test_brotli_compress_invalid(brotli: ModuleType) -> None:
    for quality in (-1, 12):
        with pytest.raises(ValueError, match=r"^Invalid Brotli quality$"):
            brotli.compress(b"", quality)

    for lgwin in (9, 25):
        with pytest.raises(ValueError, match=r"^Invalid Brotli window size$"):
            brotli.compress(b"", lgwin=lgwin)


@pytest.mark.benchmark
@pytest.mark.parametrize(FILE_PARAMS[0], FILE_PARAMS[1][:1])
def test_benchmark_brotli_decompress(brotli: ModuleType, name: str, digest: str, benchmark: BenchmarkFixture) -> None:
    assert hashlib.sha256(benchmark(brotli.decompress, _get_stream(name))).hexdigest() == digest


@pytest.mark.benchmark
def test_benchmark_brotli_compress(brotli: ModuleType, benchmark: BenchmarkFixture) -> None:
    data = brotli_python.decompress(_get_stream("alice29.txt"))
    assert brotli.decompress(benchmark(brotli.compress, data)) == data
