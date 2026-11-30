"""LZX compression and decompression.

This is the variant of LZX that WIM files and WOF compressed files use. Every chunk of at most 32768 bytes is
compressed on its own with a window of 32768 bytes. The E8 translation is always done, with a translation size of
12000000. The size of a block is a 1 bit for the default size of 32768 bytes, or a 0 bit and a 16-bit size.

This follows the decoder of ``wof.sys`` on Windows.

References:
    - https://github.com/ebiggers/wimlib/blob/master/src/lzx_decompress.c
"""

from __future__ import annotations

import bisect
import io
import itertools
import struct
from collections import defaultdict, deque
from typing import BinaryIO

from dissect.util.compression.huffman import HuffmanDecoder, HuffmanEncoder
from dissect.util.stream import BitStream

_H = struct.Struct("<H")
_i = struct.Struct("<i")
_3I = struct.Struct("<3I")

WINDOW_SIZE = 32 * 1024
BLOCK_SIZE = 32 * 1024
E8_FILE_SIZE = 12_000_000

VERBATIM = 1
ALIGNED = 2
UNCOMPRESSED = 3

# The number of extra bits and the base of each position slot, the first 3 slots are the recent offsets
# The base is the offset plus 2, so the offset of slot 3 is 1
EXTRA_BITS = [0, 0, 0, 0] + [bits for bits in range(1, 14) for _ in range(2)]
POSITION_BASES = list(itertools.accumulate((1 << bits for bits in EXTRA_BITS[:-1]), initial=0))

MAIN_SYMBOLS = 256 + len(EXTRA_BITS) * 8
LENGTH_SYMBOLS = 249
PRETREE_SYMBOLS = 20
ALIGNED_SYMBOLS = 8

MIN_MATCH = 2
MAX_MATCH = 257
CHAIN_LIMIT = 128


class _BitStream(BitStream):
    """Bit stream reader for 16-bit little endian words, that raises an error when bits past the end are removed.

    Peeking past the end returns zero bits, so that a Huffman code can be peeked at the end of the input.
    """

    def __init__(self, fh: BinaryIO):
        super().__init__(fh, word_size=2, byteorder="little")
        self.end_offset = fh.seek(0, io.SEEK_END)

    def remove(self, n: int) -> None:
        # Every removal follows a peek, so all bits up to the end are buffered
        # A half word at the end lacks its high byte with its first 8 bits, so none of its bits can be removed
        if n > self.bits or (self._byte_offset > self.end_offset and n > self.bits - 16):
            raise ValueError("Truncated LZX stream")

        self.bits -= n
        self.buffer &= (1 << self.bits) - 1


class _BitWriter:
    """Bit stream writer, writing the most significant bit first to 16-bit little endian words."""

    def __init__(self):
        self.dst = bytearray()

        self.buffer = 0
        self.bits = 0

    def write(self, n: int, value: int) -> None:
        self.buffer = (self.buffer << n) | value
        self.bits += n

        while self.bits >= 16:
            self.bits -= 16
            self.dst += _H.pack(self.buffer >> self.bits)
            self.buffer &= (1 << self.bits) - 1

    def flush(self) -> None:
        if self.bits:
            self.write(16 - self.bits, 0)


def _build_decoder(lengths: list[int], max_bits: int) -> HuffmanDecoder:
    # The codes must fill the whole code space or not be used at all
    if len(lengths) - lengths.count(0) == 1:
        raise ValueError("Invalid Huffman tree")

    decoder = HuffmanDecoder(len(lengths), max_bits)
    decoder.import_lengths(lengths)
    return decoder


def _build_encoder(counts: list[int], max_bits: int) -> HuffmanEncoder:
    # A single code doesn't fill the whole code space
    if len(counts) - counts.count(0) == 1:
        counts[counts.index(0)] = 1

    encoder = HuffmanEncoder(len(counts), max_bits)
    encoder.import_counts(counts)
    return encoder


def _read_lengths(stream: _BitStream, previous: list[int]) -> list[int]:
    # The code lengths are coded with a pretree as the difference with the code lengths of the previous block
    decoder = _build_decoder([stream.read(4) for _ in range(PRETREE_SYMBOLS)], 15)

    lengths = []
    while len(lengths) < len(previous):
        if (symbol := decoder.decode(stream)) == 17:
            lengths.extend([0] * (stream.read(4) + 4))
        elif symbol == 18:
            lengths.extend([0] * (stream.read(5) + 20))
        elif symbol == 19:
            count = stream.read(1) + 4
            if (symbol := decoder.decode(stream)) > 16:
                raise ValueError("Invalid Huffman tree")
            lengths.extend([(previous[len(lengths)] - symbol) % 17] * count)
        else:
            lengths.append((previous[len(lengths)] - symbol) % 17)

    # Windows ignores the part of a run that goes past the last code length
    return lengths[: len(previous)]


def _write_lengths(writer: _BitWriter, lengths: list[int]) -> None:
    # A run of 4 to 51 zero code lengths becomes one symbol 17 or 18. Any other code length becomes its difference from
    # the same code length in the previous block. There is no previous block, so that code length is 0.
    symbols = []
    offset = 0
    while offset < len(lengths):
        count = 0
        while count < 51 and offset + count < len(lengths) and lengths[offset + count] == 0:
            count += 1

        if count >= 20:
            symbols.append((18, 5, count - 20))
        elif count >= 4:
            symbols.append((17, 4, count - 4))
        else:
            count = 1
            symbols.append((-lengths[offset] % 17, 0, 0))
        offset += count

    counts = [0] * PRETREE_SYMBOLS
    for symbol, _, _ in symbols:
        counts[symbol] += 1

    encoder = _build_encoder(counts, 15)
    for length in encoder.lengths:
        writer.write(4, length)

    for symbol, n, value in symbols:
        writer.write(encoder.lengths[symbol], encoder.codes[symbol])
        writer.write(n, value)


def _translate_e8(buf: bytearray, encode: bool) -> None:
    # The relative target of a call instruction (E8) becomes an absolute one, so that calls to the same target repeat
    # The last 10 bytes are not translated
    offset = buf.find(0xE8)
    while 0 <= offset < len(buf) - 10:
        if -offset <= (value := _i.unpack_from(buf, offset + 1)[0]) < E8_FILE_SIZE:
            if encode:
                value = value + offset if value < E8_FILE_SIZE - offset else value - E8_FILE_SIZE
            else:
                value = value - offset if value >= 0 else value + E8_FILE_SIZE
            _i.pack_into(buf, offset + 1, value)

        offset = buf.find(0xE8, offset + 5)


def compress(src: bytes | BinaryIO) -> bytes:
    """LZX compress a chunk from a file-like object or bytes.

    Produces a single verbatim block, using a minimum match length of 3.

    Args:
        src: File-like object or bytes to compress, at most 32768 bytes.

    Returns:
        The compressed data.
    """
    if not hasattr(src, "read"):
        src = io.BytesIO(src)

    # Read one byte more than fits ...
    if not (data := bytearray(src.read(WINDOW_SIZE + 1))):
        return b""

    # ... so that we can check if we're compressing the maximum size of a single block
    if len(data) > WINDOW_SIZE:
        raise ValueError("Data is larger than the LZX window size")

    _translate_e8(data, encode=True)
    data = bytes(data)

    symbols = []
    main_counts = [0] * MAIN_SYMBOLS
    length_counts = [0] * LENGTH_SYMBOLS

    recent = [1, 1, 1]

    # A match of 3 bytes is at most 32765 bytes back, the largest distance that the position slots can code
    chains = defaultdict(lambda: deque(maxlen=CHAIN_LIMIT))
    offset = 0

    while offset < len(data):
        length = 0
        distance = 0

        for match_offset in reversed(chains.get(data[offset : offset + 3], ())):
            match_length = 3
            while (
                match_length < MAX_MATCH
                and offset + match_length < len(data)
                and data[match_offset + match_length] == data[offset + match_length]
            ):
                match_length += 1

            if match_length > length:
                length = match_length
                distance = offset - match_offset

        symbol = data[offset]
        length_symbol = None
        extra_bits = (0, 0)

        if length == 0:
            # Literal
            length = 1
        else:
            # Match, using the slot of a recent offset if there is one, it then swaps places with the first
            if distance in recent:
                slot = recent.index(distance)
                recent[slot] = recent[0]
                recent[0] = distance
            else:
                slot = bisect.bisect(POSITION_BASES, distance + 2) - 1
                extra_bits = (EXTRA_BITS[slot], distance + 2 - POSITION_BASES[slot])
                recent = [distance, recent[0], recent[1]]

            # A long length continues with a symbol of the length tree
            if (length_header := length - MIN_MATCH) >= 7:
                length_symbol = length_header - 7
                length_header = 7

            symbol = 256 + (slot << 3) + length_header

        symbols.append((symbol, length_symbol, extra_bits))
        main_counts[symbol] += 1
        if length_symbol is not None:
            length_counts[length_symbol] += 1

        for i in range(offset, offset + length):
            chains[data[i : i + 3]].append(i)
        offset += length

    # The length tree is empty if no match is longer than 8 bytes
    main_encoder = _build_encoder(main_counts, 16)
    length_encoder = _build_encoder(length_counts, 16)

    writer = _BitWriter()
    writer.write(3, VERBATIM)
    if len(data) == BLOCK_SIZE:
        writer.write(1, 1)
    else:
        writer.write(1, 0)
        writer.write(16, len(data))

    # The code lengths of the literals and the matches are coded separately
    _write_lengths(writer, main_encoder.lengths[:256])
    _write_lengths(writer, main_encoder.lengths[256:])
    _write_lengths(writer, length_encoder.lengths)

    for symbol, length_symbol, (n, value) in symbols:
        writer.write(main_encoder.lengths[symbol], main_encoder.codes[symbol])
        if length_symbol is not None:
            writer.write(length_encoder.lengths[length_symbol], length_encoder.codes[length_symbol])
        writer.write(n, value)

    writer.flush()
    return bytes(writer.dst)


def decompress(src: bytes | BinaryIO, size: int) -> bytes:
    """LZX decompress a chunk from a file-like object or bytes.

    The data has no end marker, so it decompresses until the decompressed size is reached. The blocks must end exactly
    at that size.

    Args:
        src: File-like object or bytes to decompress.
        size: The decompressed size of the chunk.

    Returns:
        The decompressed data.
    """
    if not hasattr(src, "read"):
        src = io.BytesIO(src)

    start_offset = src.tell()
    stream = _BitStream(src)
    dst = bytearray()

    # The code lengths of a block are relative to those of the previous block
    main_lengths = [0] * MAIN_SYMBOLS
    length_lengths = [0] * LENGTH_SYMBOLS
    recent = [1, 1, 1]

    while len(dst) < size:
        block_type = stream.read(3)
        block_size = BLOCK_SIZE if stream.read(1) else stream.read(16)
        if not 0 < block_size <= size - len(dst):
            raise ValueError("Invalid LZX block size")

        if block_type == UNCOMPRESSED:
            # The recent offsets and the data start at the 16-bit boundary after the current bit, so 16 bits further if
            # the stream is already aligned
            src.seek(start_offset + ((stream.tell() - start_offset * 8) // 16 + 1) * 2)

            if len(buf := src.read(12 + block_size)) != 12 + block_size:
                raise ValueError("Truncated LZX stream")

            recent = list(_3I.unpack_from(buf))
            dst += buf[12:]

            # The data is padded to 16 bits, the bit stream continues after it
            src.seek(block_size & 1, io.SEEK_CUR)
            stream = _BitStream(src)
            continue

        aligned_decoder = None
        if block_type == ALIGNED:
            aligned_decoder = _build_decoder([stream.read(3) for _ in range(ALIGNED_SYMBOLS)], 7)
        elif block_type != VERBATIM:
            raise ValueError("Invalid LZX block type")

        # The code lengths of the literals and the matches are coded separately
        main_lengths = _read_lengths(stream, main_lengths[:256]) + _read_lengths(stream, main_lengths[256:])
        length_lengths = _read_lengths(stream, length_lengths)

        main_decoder = _build_decoder(main_lengths, 16)
        length_decoder = _build_decoder(length_lengths, 16)

        block_end = len(dst) + block_size
        while len(dst) < block_end:
            if (symbol := main_decoder.decode(stream)) < 256:
                dst.append(symbol)
                continue

            symbol -= 256
            length = symbol & 7
            slot = symbol >> 3

            if length == 7:
                length += length_decoder.decode(stream)
            length += MIN_MATCH

            if slot < 3:
                # A recent offset, it swaps places with the first
                offset = recent[slot]
                recent[slot] = recent[0]
                recent[0] = offset
            else:
                # In an aligned block, the last 3 extra bits of an offset are coded with the aligned tree
                bits = EXTRA_BITS[slot]
                if aligned_decoder is not None and bits >= 3:
                    offset = (stream.read(bits - 3) << 3) + aligned_decoder.decode(stream)
                else:
                    offset = stream.read(bits)
                offset += POSITION_BASES[slot] - 2
                recent = [offset, recent[0], recent[1]]

            if not 0 < offset <= len(dst):
                raise ValueError("Invalid match distance")

            if len(dst) + length > block_end:
                raise ValueError("Invalid match length")

            if length <= offset:
                dst += dst[-offset : (-offset + length) or None]
            else:
                # The match overlaps the output it produces, so it repeats the last offset bytes
                chunk = dst[-offset:]
                dst += chunk * (length // offset)
                dst += chunk[: length % offset]

    _translate_e8(dst, encode=False)
    return bytes(dst)
