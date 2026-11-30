from __future__ import annotations

import hashlib
import io
from typing import TYPE_CHECKING

import pytest

from dissect.util.compression import lzx

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture


# Every vector decompresses to the same data with the LZX decoder of wof.sys on Windows
PARAMS = (
    ("data", "size", "digest"),
    [
        # Compressed on Windows (compact.exe /exe:lzx), the last chunk of attrib.exe as an aligned offset block
        pytest.param(
            "00431407427100002200563400000f6072ad9d55a593d1997c8083e67ba5d5b66a9cdbb9b6b6068bcd9dacad0e50ddeddbeeddcde7eef7de"
            "706b6f0a4cc006104709477e5ed802493f8c00818f2042e080324022400a54a0e0221121480200008c0018cd01003b58b4e475fa07480b78"
            "014ce1733e1c8803700937448b342073a34d6e2ba56a02e108ead8b6364742005a340c0241001f018f407f848cff00100000530050363056"
            "b5b7596c840ff2133741df1c73c9257f29ef0158cfb70bfc913d4ae1a0e015189eb0c77505ee8f6a8796ef34d1d139680811714e04a97a11"
            "dca2d70bfb167d665e57e57e4815c5f0d0bdb09ed25eb71dce61102ce5f45414ba73d823f2ca94cabb66fc1394dbdf36e01dd48bf320eb85"
            "9e21cfec41b01d5a92aed92c0d89a0a615ff9113eacd18949214543a737286305bd845f8bca894eb852df1ec5e88917ebb7d5411555cbf0b"
            "a017212bdb5a06de61181886866161181f86d0fc0124e2c02cd8567ec198441991aaeb60115fcc73c4a211749ef37e541bedb7aead8388f0"
            "f0f02c72f8f69bd9aef9595be21f0e48fdf705ae2838bec0bd7a62bb892bd230179c4bdcae4c96989220b8d9516890759f72ac61395b4d07"
            "9139196d863660d2b2f3964d9d9e9193d95f5a2dad4697c315665a590b71e919d748cc1406c76ab820742fc78eac4852cf8719a9691aea2d"
            "3bdb1a23cdc271c485d14dea5b67bf05add5d8fe36b6d437d6c1abeb63a67f5f294b31a9a8be868fe1e236ea9784a718833b5dc4aef4b73b"
            "135d3db1c7cb9d384e667113cfcf1a99fe90334b77a3c628da4dcd4d3860ddbb1e3bd7df4a6ca32da98db5ab3685d7c2e166741c9c4f8571"
            "fd553582a15c87b57d9a7632255f4873677dae0d387ae79d5857225c089e22dbe50b63f0a4220d51625d19655c6d7a66a759fefcfafdd2bc"
            "c3595faa2fc909935def91138c46ed6f4676cbfa01df3b981575867a9de426a496b832d14df37cbea0e93c6ece9584362d99b7832a3a9f7d"
            "4ce96a3cb1c9e0a465e9e1e378d9fbf4f494eba132df6fc5f1a7969d0fd0f36b4973001507a62a766b2014e0a56072074699b28ef70455c9"
            "71ecfd0148b270a4f8c9e4a9aa5e4c7ccfba21a3541580830a606001c4ac53a21360d48950e34338fac8c00c9f261cb5817aee221a904618"
            "21ae076e65203b1451c7ba297b8451aed4ac60c8e6d7c2b81a467f18641c2a9d5f00bddcbf68a10d377e950efd12f6380c7e56e80eac04a0"
            "34a93be0140eee94ad218f062d16f141b84166b08472f05dc0b4be9b249000a21bb0b11c0a94cb6d514e0c373f24e46118e680d2cc0964e4"
            "50cb0ce4644ad9062b90f2286caf9630a428d684b609ae58ef40a99ad8daef9601c79f19ba389f15af5162841bc64cf2a4b8b98aa223b94b"
            "75d00079c0a5bad2fd182f94e2f2d895ed7b537e11b410655f2af79ed2800c28e144ba4a89c84fdddd388f00abd6ee44fcd6a9f78872bf4d"
            "e5f29b3621a684a940a9eb73f827bdf0cd4c77eada23ec1755d42f648debba572a30d848cc73492d996d3d2e2acf88b507d4bc37cf47d3f4"
            "4cfcdccf2148ba294d63f9ed01fe0e7a85a9699752e192fb363e82cabe574fe12b19eec23eb89f640ba4b1caeb7e6605e82cc983452d031f"
            "62774092f35ff212f2eacc411fa1d5de9ab05d601806866161181ed3b72e0edd2a7428c3021233b09c01000b42eb35c4aa21680d817787df"
            "1b80d76058da59da595a06da87d01e8b3c4c789ce5c1c74b2b2f7fde23e9331414972022da5675ab924246f98b1caf3e92eb90825080a43e"
            "5e3e180686616118188686617f180080",
            12288,
            "25db8aa9bc6fb971eb2350a712267dfe7589bf860c2ab94a6cd0b2341a47b3e4",
            id="windows",
        ),
        # Compressed with wimlib, call instructions of which the targets are translated
        pytest.param(
            "144008a2030000000000140000500f251a717d349101eaab331f46e3028d68e464db958946a8b69900e2000000000023230057000b0c726b"
            "a90601111a8fd1041b235b0bffff00000000000001001890e1868c5beffb5bbe53d15858bd5239ace6c20b5a67c68305a0a624bdaf42c6ce"
            "3e183c972a4416e2f4e4e59c63ced9413a87ec45c5e46d9b3abf64ebc9c2833ab6f0a964c73800a6",
            330,
            "5da512e85e1ff9e87fddb2cd697d9770685f71954a8ca3cc56bfd96d2faa1836",
            id="e8",
        ),
        # Compressed with wimlib, verbatim and aligned offset blocks, of which the code lengths are relative to those of
        # the previous block
        pytest.param(
            "5f420d2b53b100001300504000004e5417bac2aa65f4df8812fd96a91159f6fb7fff10a50000540046330400bc604c71227bde1806db3c08"
            "8241ccf80937c386a2307c435f4a9a122f2d4d894417c32fbc0b4d1ebfe2ef71e31d39deefc720d800000a0088aa08a87960af45b5984fb1"
            "d48a9fe6e767e7e717cf1717e3fbf1e13f642fef8793f2fcff789fbcbf46ff0bf2e258ff76b1e745ff38644ddf1c774fed5b7556a4df8534"
            "47baee2776be151c7f71d89ccff7687f38fc63a58a76cb79f320f34fedbc5c5ce599f66557310ebda84e053d5c1535f4796aba6060022a51"
            "d0abeaf0e5b4c581f9513e6a26aeaa69736a53d0d2ffa776ceea6294bc8da06712a0b8da42d7efc573f1c058a27c6ba9b17e294a1b78e2e8"
            "e8dfe9f050fb890c34cd8ae248dd1e76c5e48c6b3357ebda7f186019223f2b676c05813aed8219d8f7ddc1b6cdaec549958f0541079fc92b"
            "f2afe5957e10f04086e7ae5b646ed06cbdc675f9017d260d3748c69e822bcae7f0cf4a8cf0bc6b1e13dc5bf1298a607c98504375175561d4"
            "0533058b38ee484a3c25d35d68e00c4340da2667111d69af28c7090e0584d785d1793463cd8b39de060360525dbd56b8aa2430f30bbea409"
            "9106ab722b1a29a150fb77cd23d7aa615215e630f408273648ef852f8275e22b144fe6a5f49d7a2cea0c28c62295c1d978f5f5df48b75c67"
            "a4cd16a8aba7da8af53218c8fd34e1c629fc4fc07f07b75e79e043358aea66a879f576454e86ca5fc728725fc0af2f5f3d9ee041d7b04b27"
            "53d8179c29e0a9d6d6af18e75b93af28975e0ffbce3a80ef0b1e4da8aa33c3bd7c2de22e6ef9674c5d29d4beab96945987e4d82eb3046c32"
            "c0d7c81a70d006d317b2d0bb04ff8bbe798e7e86253c581d34bf25bce546b29aa5989f6133e0d383233f637cc21465132b0cda85cda44205"
            "049c6dc19782683b751989467ada4e5b5ac258d3f3ad5747d1917298406c78bd6a2aa5cba93bea7c61286ca920f7b91a60bd87f8e6db1677"
            "b9009d931d5fdb43fdde7e06deae41b90d50f174de746c356e0c453bb597b1573d83cda1bc03e6f4358604dc4d7d7be3a9d95887780b738c"
            "f5cbc06ecb38a65d51815f0bc3f7fb3e8f7c6dd564ddd8a93cd116cc0bd0f3cb7a5da3676b851f9b581da123c53b0588294e88d220f6074a"
            "152677af4c99c2bdf13df7befec0e94bf7c0fbba13df16efb0f7e03def7df7b5cfbbf2bd9cbff0f9f23d653ef88d67f2fedeb807f41f878f"
            "a107c0dff2f7dffbfea3fa927a30eb975c827a64c93a39414219c8fa2456791a4f1f27642209bd223e695fa51e31dffb8388a51c515decc7"
            "b44c12a57475ca54c8215ae3a63ed6d9fcc06ac84c51e84f28d299a8d8d75a4442be92a4a9a8724a9f84238eb14515905284340ba58068d0"
            "a2be16191d85b4105516a1a9746c82e852cbe2ae77487964295e0f886f9295dcd4adb9fb0c2314418f9afdb618ad032ad351dbd8ac0ca591"
            "922c326229d7f9ee1123409ba0bf4b8d56256914a11d4077146ae15109cb95d15b6f7fcabb5a061989fc7707871f6426d148a6c59dbbd953"
            "096fcc0e59a3d529c10aab918a1caca711dad1695631ecc858b1916d9536056a556e0e8aee5a55d50de143c071b28cd86d45d8c139da4b35"
            "355aada2bb3dbb958726cd6425de55c968b516c95b364852a3dba561f2d5b1bc6d59e1925a22a43c7635dbe19c4a282029edbf4027bbf4a3"
            "0c54dbe56a1c5b0846bf878f10e8cb5831124c74335b9b802a80e526e1cb0b244e42285b257e43b657552b4cae650aa593340393eeea23a6"
            "9693bab6d80867d443f0b46bcb5866bdc51a6e4a2c1912f094ee34e5a965c4b6789a6948b70278f45ab693c94b94b116b223e42aca9e34c8"
            "01be100000000400600000002006ad75fb3ef9ef76146477654565667054d9b68a53cb9cf61424f5cce86193864651a014bacd6e4642f408"
            "118c92c82339ce078f40ca0ce9633e9a74768fc343c74c8f340f3c7497ddb27aceeefb63010c000100001100040c653aefd9fbbe7fe9fdb1"
            "447d23360a7399f386873f93555e805c0718e1016ca7f97da13fb9c73319fa8ef952f293a343a610bd4b6e71ed8709ea75c0e29f1f53aba7"
            "26a67f810ae38b0f610b22c1865f48f60d6e1286c7bd5dc683e1026ecd347472ed594ed8931fd2823d038b1b5cf4c7e53f9598b9fd3621c1"
            "76ae1ce79ac5b883d2e1240e15bd630926a7b8f01daf210a1c4b486020f51ccfb1b8700468136684c68a5ca06fd8b8d07c005058f01e2a3b"
            "64907d8594ac095b084ddc51bd9e9a313788096e06cccd85276a799933379dbb46188f91657ad99034a1c525c393607446d2b9490185d062"
            "00a970deee46d79f8d6b7c55610e12bf9d03cf239f2e105b7d3c999a843cab9e0b01f31ac2e2313d8b3e9047224982ec142a3e87bf255b80"
            "5747fc00222d83559a445def14c9cad4c240b72855cdde5b7690938f5a1d0976fd0b7550c98d362ff45443b30d00e0aeb90f3b51aa4a88d2"
            "84e952bee2a85e0a94f27cf86bac1dc1c28b33bddc1e945df6c51094bb87406db870a8083921a34f9e9f1e123c4e3bef4d95ab023abfa3b2"
            "f9343a14ac99c7250bc6009a3a85893562424346bba0fcf637b404ce2bb930e5ab0edb6c35246c92d9f4c594aae1ce945b348e02f054f237"
            "dac32c6e015d8815cbf5ff7993a336585006980a8f289c9b3255e0cd22012a9f470c31d6ec5e12f6177c96f2f7984c91b4a31c9decc955aa"
            "6bd40fe40be74d9631bd0a3f3114d95cad011d3a9197d62260a11ad5f740a51518474a9c77a036dd7e6eabd7e577753f3a2e43c837e6e46e"
            "364602afed487b1a95cff96d2b1d6390ba2e463388921705fc312305bcbd7d1d7406b7c29e82b0590ac5ab550b1403052042e5b5265c5053"
            "cf811e9ac958a42ad176c616d8d29a52e2fbcf378b8f0b28eb00594465cf0901f21835239c529124e3c46aa6c59276e96be227825961e200"
            "d5009704a434e6f6439bdb9253ec28750c99d44d8c627ba465374f4437829a5c15381a474c4c815400e44abf765753b53e2f29d7155f7d39"
            "02cbd6a80dd5ca642f68d4488baaae5649b0e4bca924464436b0340c9223c6c2edd5524f8b02a6e633a10478bf28b365c38a7bd55ecee418"
            "56bd57c13e1a6065462bf297446be567cfa2e09faa45ff71c65456bbc2d716b9b728e4980b453bafccf69ea2a5ba6c870d19c9c74682c306"
            "11c730d71069668b61e7167283122600a31aa71fb67844a0cf926aea6365b5498eefb8d8a74a391322d566619d71a4eeccf6c6ada7c817e2"
            "330240a793a21a41892a34dd54e5034d5a5a58230c6a22d7268c310e6eb19840bf8ddef12ba8a5f485c5a610ae02a36673c1817e3a2b88f5"
            "8770c32c2ef36fc27be4d0d959f570a9ca81ac24d8c7963c21a55e3cdd52d919d6c87524c681f6372d92190cb44e0315a182a994bb78ec93"
            "a9f1b4905f91864960f396b737e2bb7bb1454551568ac749338a31c8d5b598992f467f819f4f914eaa20ce55811d9b40f5a4ac4141afc5ac"
            "7e792fd3ea6cfecfb20f3e65ce6719b171b1b9bf704fbba63c1b73800b17a7ff881e950ede149564a7767388415d0acff7cf027485b0a56e"
            "69ef67fa13fae82db1726c6fdf0743aef0f48682c7f44e86cbbb879721d0eaa8a51682d357b6fba8c01764c43eef549f790b4b89cc51d31b"
            "fb8515ad77cb563e9b0c2ba556f1b1bef825f2af7d9a253fe95cb2dd7450b82613549f85c0c7f4ebe79b35cafba040d111295c9e6d6f45e5"
            "ef11a94a56151330926e49a6c8ec292115e30ee2ee2446a7032be03c00f0",
            16465,
            "c90c03e104e503709b8e764e7d879fab137207d86672e08a7e774cdbdcd81a67",
            id="multi-block",
        ),
        # An uncompressed block of an odd size, followed by a verbatim block that uses the recent offsets of its header
        pytest.param(
            "01600030030000000a000000130000003031323334353637383961626364656667686900002000c0000000000200210067037ddf8cff0000"
            "00000000800c3e881212df2f7dbf00f10000000000000100ff0ffefff846",
            31,
            "5d775cd18932d954e6074a3f260817809aab15a7bee3555fcd0203a377030a22",
            id="uncompressed",
        ),
        # A verbatim block that ends on a 16-bit boundary, followed by an uncompressed block that starts 16 bits further
        pytest.param(
            "022000200000000020013300fd0f55450000ff1ffaff00040000000000000400ff3ff0ff00100000000000001000ffffe5ff018d4523e173"
            "4e19b5959df19d6fd8f712d056340300000001000000010000000100000058595a00",
            37,
            "a7e6eb545fe56fb6c13bb77c846cb920f0fe6691c368671774fbe22e4f8fa3e1",
            id="uncompressed-aligned",
        ),
        # A verbatim block of which the code lengths of the length tree end with a run of zeros past the last one
        pytest.param(
            "002000b20000000000000120da07f7fda8df00000000000004004300ff27e0ff00800000000000008700ffffe3ff0070",
            11,
            "31a6c151961dfc343338faf3cb402e1ce609f576065114807694bca96354366d",
            id="run-past-end",
        ),
    ],
)


@pytest.mark.parametrize(*PARAMS)
def test_lzx_decompress(data: str, size: int, digest: str) -> None:
    assert hashlib.sha256(lzx.decompress(bytes.fromhex(data), size)).hexdigest() == digest
    assert hashlib.sha256(lzx.decompress(io.BytesIO(bytes.fromhex(data)), size)).hexdigest() == digest


def test_lzx_decompress_offset() -> None:
    """Test whether a file-like object is decompressed from its position, to which the word boundaries are relative."""
    data, size, digest = PARAMS[1][3].values
    fh = io.BytesIO(b"\x00" + bytes.fromhex(data))
    fh.seek(1)

    assert hashlib.sha256(lzx.decompress(fh, size)).hexdigest() == digest


# A verbatim block of the literals "a", "b" and a match of 3 bytes at distance 1
VALID = "002000500000000000002120da07dfa7007f00000000000002000121df67fd7d00840000000000000400ff3ff9ff00b0"


@pytest.mark.parametrize(
    ("data", "size", "message"),
    [
        # A block of type 4 and 10 bytes
        pytest.param("008000a0", 10, "Invalid LZX block type", id="block_type"),
        # A block of 5 bytes, while the decompressed size is 4
        pytest.param(VALID, 4, "Invalid LZX block size", id="block_size"),
        # A pretree with a single code, too few to fill the whole code space
        pytest.param("00200011000000000000000000000000", 1, "Invalid Huffman tree", id="single_code"),
        # A match at distance 1, before anything is decompressed
        pytest.param(
            "002000200000000000000101ff07ffff00e000000000000042044f02fbbe88fb00000000000000007f08ffff00f3",
            2,
            "Invalid match distance",
            id="match_distance",
        ),
        # The literal "a" and a match of 3 bytes, in a block of 3 bytes
        pytest.param(
            "002000300000000000002102da077d9f40fc000000000000080005847d9ff6f700100000000000001000ffffe5ff",
            3,
            "Invalid match length",
            id="match_length",
        ),
        pytest.param(VALID[:-4], 5, "Truncated LZX stream", id="truncated"),
        # The last word lacks its high byte with its first bits
        pytest.param(VALID[:-2], 5, "Truncated LZX stream", id="truncated_half_word"),
        # An uncompressed block of 10 bytes, of which the last byte is missing
        pytest.param(
            "006000a0010000000100000001000000303132333435363738",
            10,
            "Truncated LZX stream",
            id="truncated_uncompressed",
        ),
    ],
)
def test_lzx_decompress_invalid(data: str, size: int, message: str) -> None:
    """Test whether invalid input raises an error, instead of resulting in wrong data."""
    with pytest.raises(ValueError, match=rf"^{message}$"):
        lzx.decompress(bytes.fromhex(data), size)


COMPRESS_PARAMS = (
    ("data",),
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"a", id="single"),
        pytest.param(b"Kusjes, van SRT!\n", id="literal"),
        # The whole window, with the default block size
        pytest.param(bytes(range(256)) * 128, id="repeated"),
        # Matches of 257 bytes, the longest, using the length tree
        pytest.param(b"ABCD" * 3 + b"E" + b"ABCD" * 300, id="long_match"),
        # Matches at the three recent offsets in turn
        pytest.param(b"abc-abc=def-def=abc-def=ghi=abc-ghi=def", id="recent_offsets"),
        # The largest distance that a match can have
        pytest.param(b"ABC" + bytes(32762) + b"ABC", id="far_match"),
        # Call instructions, of which the targets are translated, also in the last 10 bytes where they aren't
        pytest.param(b"\xe8\x00\x01\x00\x00\x90" * 100 + b"\xe8\x10\x00\x00\x00" * 2, id="e8"),
        pytest.param(
            b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(1024)),
            id="incompressible",
        ),
    ],
)


@pytest.mark.parametrize(*COMPRESS_PARAMS)
def test_lzx_compress(data: bytes) -> None:
    """Test whether compressing and decompressing data results in the original data."""
    assert lzx.decompress(lzx.compress(data), len(data)) == data
    assert lzx.decompress(lzx.compress(io.BytesIO(data)), len(data)) == data


def test_lzx_compress_too_large() -> None:
    """Test whether compressing more data than fits in the window raises an error."""
    with pytest.raises(ValueError, match=r"^Data is larger than the LZX window size$"):
        lzx.compress(bytes(32769))


def test_lzx_compress_reduces_size() -> None:
    """Test whether compressing data that has a lot of matches results in a smaller stream."""
    data = bytes(range(256)) * 128
    assert len(lzx.compress(data)) < len(data)


@pytest.mark.benchmark
@pytest.mark.parametrize(*PARAMS)
def test_benchmark_lzx_decompress(data: str, size: int, digest: str, benchmark: BenchmarkFixture) -> None:
    assert hashlib.sha256(benchmark(lzx.decompress, bytes.fromhex(data), size)).hexdigest() == digest


@pytest.mark.benchmark
def test_benchmark_lzx_compress(benchmark: BenchmarkFixture) -> None:
    assert hashlib.sha256(benchmark(lzx.compress, bytes(range(256)) * 128)).hexdigest() == (
        "3b1eb38884f56df886f3a4ba15b66b53b8330364fb4a94709b79a0ac420a2096"
    )
