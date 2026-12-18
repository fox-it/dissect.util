"""Brotli compression and decompression.

This is the Brotli format of RFC 7932. Decompression also supports the large window Brotli of RFC 9841, with windows of
up to 1 GiB.

References:
    - https://www.rfc-editor.org/rfc/rfc7932
    - https://www.rfc-editor.org/rfc/rfc9841#section-6
    - https://github.com/google/brotli
"""

from __future__ import annotations

import io
import itertools
from array import array
from bisect import bisect
from collections import deque
from typing import BinaryIO
from zlib import crc32

from dissect.util.compression.brotli.dictionary import get_word
from dissect.util.compression.huffman import HuffmanDecoder, HuffmanEncoder

LITERAL_SYMBOLS = 256
COMMAND_SYMBOLS = 704
MAX_CODE_LENGTH = 15

MIN_MATCH = 4
CHAIN_LIMIT = 128
# The compressor starts a new meta-block after this many bytes, only a match at the end can make it larger than that
BLOCK_SIZE = 1 << 16
MAX_BLOCK_SIZE = 1 << 24

# The number of extra bits and the base of each insert length code, copy length code and block count code
INSERT_EXTRA_BITS = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24]
INSERT_BASES = list(itertools.accumulate((1 << bits for bits in INSERT_EXTRA_BITS[:-1]), initial=0))
COPY_EXTRA_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24]
COPY_BASES = list(itertools.accumulate((1 << bits for bits in COPY_EXTRA_BITS[:-1]), initial=2))
BLOCK_COUNT_EXTRA_BITS = [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24]
BLOCK_COUNT_BASES = list(itertools.accumulate((1 << bits for bits in BLOCK_COUNT_EXTRA_BITS[:-1]), initial=1))

# An insert-and-copy symbol combines an insert length code and a copy length code. The low 6 bits are the low 3 bits of
# both codes, the bits above it are an index in this list of their high bits. The first two reuse the last distance.
COMMAND_CELLS = [(0, 0), (0, 8), (0, 0), (0, 8), (8, 0), (8, 8), (0, 16), (16, 0), (8, 16), (16, 8), (16, 16)]

# The first distance symbols refer to one of the last four distances, with a difference of up to 3
DISTANCE_SHORT_CODES = [(0, 0), (1, 0), (2, 0), (3, 0)]
DISTANCE_SHORT_CODES += [(index, delta) for index in (0, 1) for delta in (-1, 1, -2, 2, -3, 3)]

# The maximum number of extra bits of a distance symbol, for regular and large windows
MAX_DISTANCE_BITS = 24
LARGE_MAX_DISTANCE_BITS = 62

# The code lengths of a prefix code are either a list of up to 4 symbols with one of these lists of code lengths, for
# 4 symbols a bit selects one of the last two ...
SIMPLE_CODE_LENGTHS = [[0], [1, 1], [1, 2, 2], [2, 2, 2, 2], [1, 2, 3, 3]]

# ... or coded with another prefix code, with symbols for repeating the previous code length or a code length of zero.
# The code lengths of that prefix code are stored in this order, with a fixed code for each code length (the number of
# bits and the code).
REPEAT_PREVIOUS = 16
REPEAT_ZERO = 17
CODE_LENGTH_ORDER = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15]
CODE_LENGTH_CODES = [(2, 0b00), (4, 0b0111), (3, 0b011), (2, 0b10), (2, 0b01), (4, 0b1111)]
CODE_LENGTH_DECODER = HuffmanDecoder(6, 4, lsb_first=True)
CODE_LENGTH_DECODER.import_lengths([bits for bits, _ in CODE_LENGTH_CODES])

# The context of a literal for each context mode (LSB6, MSB6, UTF8 and signed), combines a value for the last byte and a
# value for the byte before it
_UTF8_LAST = [
    *(0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    *(8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12),
    *(44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12),
    *(12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48),
    *(52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12),
    *(12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56),
    *(60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0),
    *([0, 1] * 32),
    *([2, 3] * 32),
]
_UTF8_SECOND_TO_LAST = [
    *([0] * 32),
    *([0] + [1] * 15 + [2] * 10 + [1] * 6),
    *([1] + [2] * 26 + [1] * 5),
    *([1] + [3] * 26 + [1] * 4 + [0]),
    *([0] * 64),
    *([0] * 32),
    *([2] * 32),
]
_SIGNED = [0] + [1] * 15 + [2] * 48 + [3] * 64 + [4] * 64 + [5] * 48 + [6] * 15 + [7]
LITERAL_CONTEXTS = [
    ([byte & 0x3F for byte in range(256)], [0] * 256),
    ([byte >> 2 for byte in range(256)], [0] * 256),
    (_UTF8_LAST, _UTF8_SECOND_TO_LAST),
    ([value << 3 for value in _SIGNED], _SIGNED),
]


class _BitStream:
    """Bit stream reader, reading the least significant bit first.

    Peeking past the end returns zero bits, so that a prefix code can be peeked at the end of the input.
    """

    def __init__(self, fh: BinaryIO):
        self.fh = fh

        self.buffer = 0
        self.bits = 0

    def peek(self, n: int) -> int:
        if self.bits < n:
            buf = self.fh.read(8)
            self.buffer |= int.from_bytes(buf, "little") << self.bits
            self.bits += len(buf) * 8

        return self.buffer & ((1 << n) - 1)

    def remove(self, n: int) -> None:
        if n > self.bits:
            raise ValueError("Truncated Brotli stream")

        self.bits -= n
        self.buffer >>= n

    def read(self, n: int) -> int:
        value = self.peek(n)
        self.remove(n)
        return value

    def read_bytes(self, n: int) -> bytes:
        """Read bytes from the next byte boundary, the bits up to there must be zero."""
        if self.read(self.bits % 8):
            raise ValueError("Invalid Brotli padding")

        buffered = min(n, self.bits // 8)
        buf = self.read(buffered * 8).to_bytes(buffered, "little") + self.fh.read(n - buffered)
        if len(buf) != n:
            raise ValueError("Truncated Brotli stream")
        return buf

    def close(self) -> None:
        """Position the file-like object at the next byte boundary, the bits up to there must be zero."""
        self.read_bytes(0)
        self.fh.seek(-(self.bits // 8), io.SEEK_CUR)


class _BitWriter:
    """Bit stream writer, writing the least significant bit first."""

    def __init__(self):
        self.dst = bytearray()

        self.buffer = 0
        self.bits = 0

    def tell(self) -> int:
        return len(self.dst) * 8 + self.bits

    def write(self, n: int, value: int) -> None:
        self.buffer |= value << self.bits
        self.bits += n

        if self.bits >= 64:
            num_bytes, self.bits = divmod(self.bits, 8)
            self.dst += (self.buffer & ((1 << num_bytes * 8) - 1)).to_bytes(num_bytes, "little")
            self.buffer >>= num_bytes * 8

    def write_stream(self, stream: _BitWriter) -> None:
        self.write(stream.tell(), int.from_bytes(stream.dst, "little") | (stream.buffer << len(stream.dst) * 8))

    def write_bytes(self, buf: bytes) -> None:
        """Write bytes at the next byte boundary, the bits up to there are zero."""
        self.dst += self.buffer.to_bytes((self.bits + 7) // 8, "little") + buf
        self.buffer = 0
        self.bits = 0


class _MatchFinder:
    """Finds the longest match for the data at an offset.

    Offsets of which the first bytes have the same hash are linked to each other, starting at the last one. The window
    can be much larger than that of other formats, so this uses tables of a fixed size to limit the memory use.
    """

    def __init__(self, data: bytes, window_size: int):
        self.data = data
        self.window_size = min(window_size, len(data))

        # The last offset for each hash, and the distance from each offset in the window to the previous one
        self.mask = (1 << self.window_size.bit_length()) - 1
        self.last = array("q", [-1]) * (self.mask + 1)
        self.links = array("I", [0]) * self.window_size

    def add(self, start: int, end: int) -> None:
        """Add the offsets in a range, these can then be found as a match."""
        for offset in range(start, end):
            key = crc32(self.data[offset : offset + MIN_MATCH]) & self.mask
            distance = offset - self.last[key]
            self.links[offset % self.window_size] = distance if distance <= min(offset, self.window_size) else 0
            self.last[key] = offset

    def find(self, offset: int, end: int) -> tuple[int, int]:
        """Return the length and the distance of the longest match that ends at or before the given end."""
        data = self.data
        length = MIN_MATCH - 1
        distance = 0

        match_offset = self.last[crc32(data[offset : offset + MIN_MATCH]) & self.mask]
        for _ in range(CHAIN_LIMIT):
            # A match is only better if it's longer, so stop if that isn't possible
            if match_offset < 0 or offset - match_offset > self.window_size or offset + length >= end:
                break

            if (
                data[match_offset + length] == data[offset + length]
                and data[match_offset : match_offset + length] == data[offset : offset + length]
            ):
                length += 1
                while offset + length < end and data[match_offset + length] == data[offset + length]:
                    length += 1
                distance = offset - match_offset

            if not (link := self.links[match_offset % self.window_size]):
                break
            match_offset -= link

        return (length, distance) if distance else (0, 0)


class _Blocks:
    """The blocks of one category of symbols in a meta-block: the literals, the commands or the distances.

    Every block has a number of symbols and a type, which selects the prefix codes of those symbols.
    """

    def __init__(self, stream: _BitStream):
        self.stream = stream
        self.num_types = _read_count(stream)

        self.type = 0
        self.previous_type = 1
        # With a single type there is only one block, which is as long as the largest meta-block
        self.remaining = 1 << 24

        if self.num_types > 1:
            self.type_decoder = _read_prefix_code(stream, self.num_types + 2)
            self.count_decoder = _read_prefix_code(stream, len(BLOCK_COUNT_BASES))
            self._read_block_count()

    def _read_block_count(self) -> None:
        symbol = self.count_decoder.decode(self.stream)
        self.remaining = BLOCK_COUNT_BASES[symbol] + self.stream.read(BLOCK_COUNT_EXTRA_BITS[symbol])

    def next(self) -> None:
        if self.num_types == 1:
            raise ValueError("Invalid Brotli block count")

        if (symbol := self.type_decoder.decode(self.stream)) == 0:
            block_type = self.previous_type
        elif symbol == 1:
            block_type = (self.type + 1) % self.num_types
        else:
            block_type = symbol - 2

        self.previous_type = self.type
        self.type = block_type
        self._read_block_count()


def _read_window_bits(stream: _BitStream) -> tuple[int, int]:
    # The base 2 logarithm of the window size, and the maximum number of extra bits of a distance
    if not stream.read(1):
        return 16, MAX_DISTANCE_BITS

    if bits := stream.read(3):
        return bits + 17, MAX_DISTANCE_BITS

    if (bits := stream.read(3)) != 1:
        return bits + 8 if bits else 17, MAX_DISTANCE_BITS

    # RFC 7932 doesn't allow this value, it's used for large window Brotli
    if stream.read(1) or not 10 <= (bits := stream.read(6)) <= 30:
        raise ValueError("Invalid Brotli window size")
    return bits, LARGE_MAX_DISTANCE_BITS


def _read_count(stream: _BitStream) -> int:
    # The number of block types or prefix codes, 1 to 256
    if not stream.read(1):
        return 1

    bits = stream.read(3)
    return (1 << bits) + 1 + stream.read(bits)


def _build_decoder(lengths: list[int], max_bits: int) -> HuffmanDecoder:
    decoder = HuffmanDecoder(len(lengths), max_bits, lsb_first=True)
    decoder.import_lengths(lengths)
    return decoder


def _build_single_decoder(symbol: int) -> HuffmanDecoder:
    # The code of a symbol that is the only one has no bits
    decoder = HuffmanDecoder(1, 0, lsb_first=True)
    decoder.table[0] = (symbol, 0)
    return decoder


def _read_prefix_code(stream: _BitStream, num_symbols: int) -> HuffmanDecoder:
    if (skip := stream.read(2)) == 1:
        num_codes = stream.read(2) + 1
        symbols = [stream.read((num_symbols - 1).bit_length()) for _ in range(num_codes)]
        if max(symbols) >= num_symbols or len(set(symbols)) != num_codes:
            raise ValueError("Invalid Brotli prefix code")

        if num_codes == 1:
            return _build_single_decoder(symbols[0])

        if num_codes == 4:
            num_codes += stream.read(1)

        lengths = [0] * num_symbols
        for symbol, length in zip(symbols, SIMPLE_CODE_LENGTHS[num_codes - 1], strict=True):
            lengths[symbol] = length
        return _build_decoder(lengths, 3)

    # The code lengths end when they fill the whole code space, except for those of a single code
    lengths = [0] * len(CODE_LENGTH_ORDER)
    space = 1 << 5
    for symbol in CODE_LENGTH_ORDER[skip:]:
        if length := CODE_LENGTH_DECODER.decode(stream):
            lengths[symbol] = length
            space -= (1 << 5) >> length
            if space <= 0:
                break

    if len(lengths) - lengths.count(0) == 1:
        decoder = _build_single_decoder(lengths.index(max(lengths)))
    elif space == 0:
        decoder = _build_decoder(lengths, 5)
    else:
        raise ValueError("Invalid Brotli prefix code")

    lengths = []
    space = 1 << MAX_CODE_LENGTH
    previous_length = 8
    previous_symbol = 0
    repeat = 0
    while space > 0 and len(lengths) < num_symbols:
        if (symbol := decoder.decode(stream)) < REPEAT_PREVIOUS:
            length = symbol
            count = 1
            if length:
                previous_length = length
        else:
            length, bits = (previous_length, 2) if symbol == REPEAT_PREVIOUS else (0, 3)

            # Directly after the same symbol, the previous count becomes the high bits of a larger count
            previous_repeat = repeat if symbol == previous_symbol else 0
            repeat = ((previous_repeat - 2) << bits if previous_repeat else 0) + stream.read(bits) + 3
            count = repeat - previous_repeat

        lengths.extend([length] * count)
        if length:
            space -= ((1 << MAX_CODE_LENGTH) >> length) * count
        previous_symbol = symbol

    if space != 0 or len(lengths) > num_symbols:
        raise ValueError("Invalid Brotli prefix code")

    lengths.extend([0] * (num_symbols - len(lengths)))
    return _build_decoder(lengths, max(lengths))


def _read_context_map(stream: _BitStream, size: int) -> tuple[list[int], int]:
    # The index of the prefix code for each combination of a block type and a context, and the number of prefix codes
    if (num_codes := _read_count(stream)) == 1:
        return [0] * size, num_codes

    max_run_bits = stream.read(4) + 1 if stream.read(1) else 0
    decoder = _read_prefix_code(stream, num_codes + max_run_bits)

    context_map = []
    while len(context_map) < size:
        if 0 < (symbol := decoder.decode(stream)) <= max_run_bits:
            context_map.extend([0] * ((1 << symbol) + stream.read(symbol)))
        else:
            context_map.append(symbol - max_run_bits if symbol else 0)

    if len(context_map) > size:
        raise ValueError("Invalid Brotli context map")

    if stream.read(1):
        # Inverse move-to-front transform
        recent = list(range(256))
        for i, index in enumerate(context_map):
            context_map[i] = recent.pop(index)
            recent.insert(0, context_map[i])

    return context_map, num_codes


def _read_length(stream: _BitStream, num_digits: int, digit_bits: int, min_digits: int) -> int:
    # The last digit can't be zero if a smaller number of digits is possible
    length = stream.read(num_digits * digit_bits)
    if num_digits > min_digits and length >> ((num_digits - 1) * digit_bits) == 0:
        raise ValueError("Invalid Brotli meta-block length")
    return length + 1


def _decompress_commands(
    stream: _BitStream,
    dst: bytearray,
    block_end: int,
    end: int,
    window_size: int,
    max_distance_bits: int,
    distances: deque[int],
) -> None:
    literal_blocks = _Blocks(stream)
    command_blocks = _Blocks(stream)
    distance_blocks = _Blocks(stream)

    # Distances up to num_direct have their own symbol. The symbols for larger distances combine the high bits and the
    # lowest postfix_bits bits of the distance.
    postfix_bits = stream.read(2)
    num_direct = stream.read(4) << postfix_bits
    num_distance_symbols = 16 + num_direct + (max_distance_bits << (postfix_bits + 1))

    context_modes = [stream.read(2) for _ in range(literal_blocks.num_types)]
    literal_map, num_literal_codes = _read_context_map(stream, literal_blocks.num_types * 64)
    distance_map, num_distance_codes = _read_context_map(stream, distance_blocks.num_types * 4)

    literal_decoders = [_read_prefix_code(stream, LITERAL_SYMBOLS) for _ in range(num_literal_codes)]
    command_decoders = [_read_prefix_code(stream, COMMAND_SYMBOLS) for _ in range(command_blocks.num_types)]
    distance_decoders = [_read_prefix_code(stream, num_distance_symbols) for _ in range(num_distance_codes)]

    while len(dst) < end:
        if not command_blocks.remaining:
            command_blocks.next()
        command_blocks.remaining -= 1

        symbol = command_decoders[command_blocks.type].decode(stream)
        insert_code, copy_code = COMMAND_CELLS[symbol >> 6]
        insert_code += (symbol >> 3) & 7
        copy_code += symbol & 7
        insert_length = INSERT_BASES[insert_code] + stream.read(INSERT_EXTRA_BITS[insert_code])
        copy_length = COPY_BASES[copy_code] + stream.read(COPY_EXTRA_BITS[copy_code])

        if insert_length > block_end - len(dst):
            raise ValueError("Invalid Brotli insert length")

        insert_length = min(insert_length, end - len(dst))
        while insert_length:
            if not literal_blocks.remaining:
                literal_blocks.next()
            count = min(insert_length, literal_blocks.remaining)
            literal_blocks.remaining -= count
            insert_length -= count

            # The prefix code of a literal depends on the two bytes before it
            map_offset = literal_blocks.type * 64
            last_contexts, second_to_last_contexts = LITERAL_CONTEXTS[context_modes[literal_blocks.type]]
            last = dst[-1] if dst else 0
            second_to_last = dst[-2] if len(dst) > 1 else 0
            for _ in range(count):
                context = last_contexts[last] | second_to_last_contexts[second_to_last]
                second_to_last = last
                last = literal_decoders[literal_map[map_offset + context]].decode(stream)
                dst.append(last)

        # The copy length of the last command is ignored if the meta-block ends with its literals
        if len(dst) == end:
            break

        if symbol < 128:
            # The distance symbol is part of the command
            symbol = 0
        else:
            if not distance_blocks.remaining:
                distance_blocks.next()
            distance_blocks.remaining -= 1

            # The prefix code of a distance depends on the copy length
            context = min(copy_length, 5) - 2
            symbol = distance_decoders[distance_map[distance_blocks.type * 4 + context]].decode(stream)

        if symbol < 16:
            index, delta = DISTANCE_SHORT_CODES[symbol]
            if (distance := distances[index] + delta) <= 0:
                raise ValueError("Invalid match distance")
        elif symbol < 16 + num_direct:
            distance = symbol - 15
        else:
            high, low = divmod(symbol - 16 - num_direct, 1 << postfix_bits)
            bits = (high >> 1) + 1
            distance = ((2 + (high & 1)) << bits) - 4 + stream.read(bits)
            distance = (distance << postfix_bits) + low + num_direct + 1

        if distance > (max_distance := min(len(dst), window_size)):
            # Distances past the window refer to a word in the static dictionary
            word = get_word(copy_length, distance - max_distance - 1)
            if len(word) > block_end - len(dst):
                raise ValueError("Invalid match length")
            dst += word[: end - len(dst)]
            continue

        if symbol != 0:
            distances.appendleft(distance)

        if copy_length > block_end - len(dst):
            raise ValueError("Invalid match length")

        copy_length = min(copy_length, end - len(dst))
        if copy_length <= distance:
            dst += dst[-distance : (-distance + copy_length) or None]
        else:
            # The match overlaps the output it produces, so it repeats the last distance bytes
            chunk = dst[-distance:]
            dst += chunk * (copy_length // distance)
            dst += chunk[: copy_length % distance]


def _write_prefix_code(writer: _BitWriter, counts: list[int]) -> HuffmanEncoder:
    # There is always a prefix code, even if it isn't used
    if not any(counts):
        counts = [1, *counts[1:]]

    encoder = HuffmanEncoder(len(counts), MAX_CODE_LENGTH, lsb_first=True)
    encoder.import_counts(counts)

    symbols = sorted((symbol for symbol, count in enumerate(counts) if count), key=encoder.lengths.__getitem__)
    if len(symbols) <= 4:
        writer.write(2, 1)
        writer.write(2, len(symbols) - 1)
        for symbol in symbols:
            writer.write((len(counts) - 1).bit_length(), symbol)

        if len(symbols) == 4:
            writer.write(1, encoder.lengths[symbols[0]] == 1)
        elif len(symbols) == 1:
            # The code of a symbol that is the only one has no bits
            encoder.lengths[symbols[0]] = 0
        return encoder

    # The code lengths end when they fill the whole code space, so without the zeros at the end
    lengths = encoder.lengths[: max(symbols) + 1]
    symbols = []
    previous_length = 8
    for length, group in itertools.groupby(lengths):
        count = len(list(group))
        if length and length != previous_length:
            symbols.append((length, 0, 0))
            previous_length = length
            count -= 1

        if count < 3:
            symbols.extend([(length, 0, 0)] * count)
            continue

        # Repeat 3 times or more, a larger count is split over multiple symbols with the high bits first
        symbol, bits = (REPEAT_PREVIOUS, 2) if length else (REPEAT_ZERO, 3)
        repeats = []
        count -= 2
        while count:
            count -= 1
            repeats.append((symbol, bits, count & ((1 << bits) - 1)))
            count >>= bits
        symbols.extend(reversed(repeats))

    counts = [0] * len(CODE_LENGTH_ORDER)
    for symbol, _, _ in symbols:
        counts[symbol] += 1

    length_encoder = HuffmanEncoder(len(counts), 5, lsb_first=True)
    length_encoder.import_counts(counts)

    # The code lengths of the code length codes end in the same way, a single one never fills the code space
    lengths = [length_encoder.lengths[symbol] for symbol in CODE_LENGTH_ORDER]
    if len(lengths) - lengths.count(0) == 1:
        length_encoder.lengths = [0] * len(counts)
    else:
        while lengths[-1] == 0:
            lengths.pop()

    skip = 0 if any(lengths[:2]) else 2 if lengths[2] else 3
    writer.write(2, skip)
    for length in lengths[skip:]:
        writer.write(*CODE_LENGTH_CODES[length])

    for symbol, n, value in symbols:
        writer.write(length_encoder.lengths[symbol], length_encoder.codes[symbol])
        writer.write(n, value)

    return encoder


def _write_window_bits(writer: _BitWriter, window_bits: int) -> None:
    if window_bits == 16:
        writer.write(1, 0)
    elif window_bits > 17:
        writer.write(4, ((window_bits - 17) << 1) | 1)
    else:
        writer.write(7, ((window_bits - 8) << 4) | 1 if window_bits < 17 else 1)


def _write_header(writer: _BitWriter, length: int, uncompressed: bool) -> None:
    # The header of a meta-block that isn't the last one
    num_nibbles = max(((length - 1).bit_length() + 3) // 4, 4)
    writer.write(1, 0)
    writer.write(2, num_nibbles - 4)
    writer.write(num_nibbles * 4, length - 1)
    writer.write(1, uncompressed)


def _get_distance_symbol(distance: int, distances: deque[int]) -> tuple[int, int, int]:
    # The symbol, the number of extra bits and the extra bits, without postfix bits and direct distances
    if distance in distances:
        return distances.index(distance), 0, 0

    bits = (distance + 3).bit_length() - 2
    high, low = divmod(distance + 3, 1 << bits)
    return 16 + ((bits - 1) << 1) + (high & 1), bits, low


def _write_commands(
    writer: _BitWriter, data: bytes, commands: list[tuple[int, int, int, tuple[int, int, int] | None]]
) -> None:
    literals = b"".join(data[offset : offset + insert_length] for offset, insert_length, _, _ in commands)
    literal_counts = [literals.count(symbol) for symbol in range(LITERAL_SYMBOLS)]
    command_counts = [0] * COMMAND_SYMBOLS
    distance_counts = [0] * (16 + (MAX_DISTANCE_BITS << 1))

    symbols = []
    for offset, insert_length, copy_length, distance in commands:
        insert_code = bisect(INSERT_BASES, insert_length) - 1
        copy_code = bisect(COPY_BASES, copy_length) - 1

        cell = (insert_code & ~7, copy_code & ~7)
        if distance and distance[0] == 0 and cell in COMMAND_CELLS[:2]:
            # The distance symbol is part of the command
            symbol = COMMAND_CELLS.index(cell) << 6
            distance = None
        else:
            symbol = COMMAND_CELLS.index(cell, 2) << 6
        symbol |= ((insert_code & 7) << 3) | (copy_code & 7)

        command_counts[symbol] += 1
        if distance:
            distance_counts[distance[0]] += 1

        insert_extra = (INSERT_EXTRA_BITS[insert_code], insert_length - INSERT_BASES[insert_code])
        copy_extra = (COPY_EXTRA_BITS[copy_code], copy_length - COPY_BASES[copy_code])
        symbols.append((symbol, insert_extra, copy_extra, data[offset : offset + insert_length], distance))

    # A single block type and prefix code for each category, without postfix bits, direct distances and contexts
    writer.write(13, 0)
    literal_encoder = _write_prefix_code(writer, literal_counts)
    command_encoder = _write_prefix_code(writer, command_counts)
    distance_encoder = _write_prefix_code(writer, distance_counts)

    for symbol, insert_extra, copy_extra, literals, distance in symbols:
        writer.write(command_encoder.lengths[symbol], command_encoder.codes[symbol])
        writer.write(*insert_extra)
        writer.write(*copy_extra)

        for literal in literals:
            writer.write(literal_encoder.lengths[literal], literal_encoder.codes[literal])

        if distance:
            symbol, bits, value = distance
            writer.write(distance_encoder.lengths[symbol], distance_encoder.codes[symbol])
            writer.write(bits, value)


def compress(src: bytes | BinaryIO, quality: int = 11, lgwin: int = 22) -> bytes:
    """Brotli compress from a file-like object or bytes.

    The arguments have the same names and defaults as those of the ``brotli`` package on PyPI.

    Args:
        src: File-like object or bytes to compress.
        quality: Ignored, all levels from 0 to 11 give the same output.
        lgwin: The base 2 logarithm of the window size, from 10 to 24.

    Returns:
        The compressed data.
    """
    if not 0 <= quality <= 11:
        raise ValueError("Invalid Brotli quality")

    if not 10 <= lgwin <= 24:
        raise ValueError("Invalid Brotli window size")

    if not hasattr(src, "read"):
        src = io.BytesIO(src)

    data = src.read()

    writer = _BitWriter()
    _write_window_bits(writer, lgwin)

    finder = _MatchFinder(data, (1 << lgwin) - 16)
    distances = deque([4, 11, 15, 16], maxlen=4)
    offset = 0

    while offset < len(data):
        block_offset = offset
        block_end = min(block_offset + MAX_BLOCK_SIZE, len(data))
        previous_distances = distances.copy()

        # A command is a number of literals followed by a match
        commands = []
        literal_offset = offset
        while offset < min(block_offset + BLOCK_SIZE, block_end):
            length, distance = finder.find(offset, block_end)
            finder.add(offset, offset + max(length, 1))
            if length == 0:
                # Literal, which is written together with the next match
                offset += 1
                continue

            symbol = _get_distance_symbol(distance, distances)
            if symbol[0] != 0:
                distances.appendleft(distance)

            commands.append((literal_offset, offset - literal_offset, length, symbol))
            offset += length
            literal_offset = offset

        if literal_offset < offset:
            # The copy length of the last command is ignored if the meta-block ends with its literals
            commands.append((literal_offset, offset - literal_offset, COPY_BASES[0], None))

        block = _BitWriter()
        _write_commands(block, data, commands)

        if block.tell() < (offset - block_offset) * 8:
            _write_header(writer, offset - block_offset, False)
            writer.write_stream(block)
        else:
            _write_header(writer, offset - block_offset, True)
            writer.write_bytes(data[block_offset:offset])
            distances = previous_distances

    # The last meta-block is empty
    writer.write(2, 0b11)
    writer.write_bytes(b"")
    return bytes(writer.dst)


def decompress(src: bytes | BinaryIO, size: int | None = None) -> bytes:
    """Brotli decompress from a file-like object or bytes.

    Decompresses until the end of the stream or, if a size is given, until that many bytes are decompressed. The size
    limits the memory use for data that isn't trusted, as a few bytes can decompress to many megabytes.

    Anything after the end of the stream is ignored. A file-like object is positioned directly after the stream, unless
    the size was reached first.

    If the size is reached first, the rest of the stream isn't checked. The native implementation decodes ahead, so it
    can raise an error for a stream that is invalid after that point.

    Args:
        src: File-like object or bytes to decompress.
        size: The maximum number of bytes to decompress.

    Returns:
        The decompressed data.
    """
    if size is not None and size < 0:
        raise ValueError("Invalid Brotli size")

    if not hasattr(src, "read"):
        src = io.BytesIO(src)

    stream = _BitStream(src)
    dst = bytearray()

    if size == 0:
        return b""

    window_bits, max_distance_bits = _read_window_bits(stream)
    window_size = (1 << window_bits) - 16
    distances = deque([4, 11, 15, 16], maxlen=4)
    is_last = False

    while size is None or len(dst) < size:
        if is_last:
            stream.close()
            break

        is_last = stream.read(1)
        if is_last and stream.read(1):
            # The last meta-block is empty
            continue

        if (num_nibbles := stream.read(2) + 4) == 7:
            # A meta-block with metadata, which is not part of the decompressed data
            if stream.read(1):
                raise ValueError("Invalid Brotli meta-block header")
            num_bytes = stream.read(2)
            stream.read_bytes(_read_length(stream, num_bytes, 8, 1) if num_bytes else 0)
        else:
            block_end = len(dst) + _read_length(stream, num_nibbles, 4, 4)
            end = block_end if size is None else min(block_end, size)

            if not is_last and stream.read(1):
                # An uncompressed meta-block
                dst += stream.read_bytes(end - len(dst))
            else:
                _decompress_commands(stream, dst, block_end, end, window_size, max_distance_bits, distances)

    return bytes(dst)
