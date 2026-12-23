"""Minimal QR code encoder: byte mode, error correction level M, versions 1-10."""

# version: (error correction bytes per block, [data bytes of each block])
_BLOCKS = {
    1: (10, [16]), 2: (16, [28]), 3: (26, [44]), 4: (18, [32, 32]), 5: (24, [43, 43]),
    6: (16, [27] * 4), 7: (18, [31] * 4), 8: (22, [38, 38, 39, 39]),
    9: (22, [36, 36, 36, 37, 37]), 10: (26, [43, 43, 43, 43, 44]),
}
_ALIGNMENT = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}
_EXP, _LOG = [0] * 512, [0] * 256
_value = 1
for _index in range(255):
    _EXP[_index] = _EXP[_index + 255] = _value
    _LOG[_value] = _index
    _value = _value << 1 ^ (0x11D if _value & 0x80 else 0)

_MASKS = (
    lambda r, c: (r + c) % 2 == 0, lambda r, c: r % 2 == 0, lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0, lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: r * c % 2 + r * c % 3 == 0, lambda r, c: (r * c % 2 + r * c % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + r * c % 3) % 2 == 0,
)


def _correction(data: list[int], count: int) -> list[int]:
    generator = [1]
    for power in range(count):
        generator = [
            (generator[index] if index < len(generator) else 0)
            ^ (_EXP[_LOG[generator[index - 1]] + power] if index else 0)
            for index in range(len(generator) + 1)
        ]
    rest = data + [0] * count
    for index in range(len(data)):
        factor = rest[index]
        if factor:
            for offset, value in enumerate(generator):
                rest[index + offset] ^= _EXP[_LOG[value] + _LOG[factor]]
    return rest[len(data):]


def _codewords(payload: bytes) -> tuple[int, list[int]]:
    for version, (correction, blocks) in _BLOCKS.items():
        length_bits = 8 if version < 10 else 16
        if 4 + length_bits + 8 * len(payload) <= 8 * sum(blocks):
            break
    else:
        raise ValueError("Too much data for this QR encoder")
    bits = f"0100{len(payload):0{length_bits}b}" + "".join(f"{byte:08b}" for byte in payload)
    capacity = 8 * sum(blocks)
    bits += "0" * min(4, capacity - len(bits))
    bits += "0" * (-len(bits) % 8)
    data = [int(bits[index:index + 8], 2) for index in range(0, len(bits), 8)]
    data += [(0xEC, 0x11)[index % 2] for index in range(sum(blocks) - len(data))]
    parts, position = [], 0
    for size in blocks:
        parts.append(data[position:position + size])
        position += size
    checks = [_correction(part, correction) for part in parts]
    result = [part[index] for index in range(max(blocks)) for part in parts if index < len(part)]
    result += [check[index] for index in range(correction) for check in checks]
    return version, result


def _remainder(value: int, polynomial: int, bits: int) -> int:
    result = value << bits
    while result.bit_length() > bits:
        result ^= polynomial << (result.bit_length() - bits - 1)
    return value << bits | result


def _penalty(grid: list[list[int]]) -> int:
    size, total = len(grid), 0
    for lines in (grid, [list(column) for column in zip(*grid)]):
        for line in lines:
            run = 1
            for index in range(1, size + 1):
                if index < size and line[index] == line[index - 1]:
                    run += 1
                    continue
                total += run - 2 if run >= 5 else 0
                run = 1
            text = "".join(map(str, line))
            for pattern in ("10111010000", "00001011101"):
                total += 40 * sum(text.startswith(pattern, index) for index in range(size - 10))
    for row in range(size - 1):
        for column in range(size - 1):
            total += 3 * (
                grid[row][column] == grid[row][column + 1]
                == grid[row + 1][column] == grid[row + 1][column + 1]
            )
    dark = sum(map(sum, grid)) * 100 / size ** 2
    return total + 10 * int(abs(dark - 50) // 5)


def matrix(text: str) -> list[list[int]]:
    version, words = _codewords(text.encode("utf-8"))
    size = 17 + 4 * version
    grid: list[list[int | None]] = [[None] * size for _ in range(size)]

    def square(row: int, column: int, radius: int, dark) -> None:
        for r in range(max(0, row - radius), min(size, row + radius + 1)):
            for c in range(max(0, column - radius), min(size, column + radius + 1)):
                grid[r][c] = int(dark(max(abs(r - row), abs(c - column))))

    for row, column in ((3, 3), (3, size - 4), (size - 4, 3)):
        square(row, column, 4, lambda distance: distance not in (2, 4))
    centres = _ALIGNMENT[version]
    for row in centres:
        for column in centres:
            if grid[row][column] is None:
                square(row, column, 2, lambda distance: distance != 1)
    for index in range(8, size - 8):
        grid[6][index] = grid[index][6] = 1 - index % 2
    grid[size - 8][8] = 1
    formats = [
        [(8, i) for i in range(6)] + [(8, 7), (8, 8), (7, 8)] + [(i, 8) for i in range(5, -1, -1)],
        [(size - 1 - i, 8) for i in range(7)] + [(8, size - 8 + i) for i in range(8)],
    ]
    for places in formats:
        for row, column in places:
            grid[row][column] = 0
    if version >= 7:
        information = _remainder(version, 0x1F25, 12)
        for index in range(18):
            bit = information >> index & 1
            grid[index // 3][size - 11 + index % 3] = bit
            grid[size - 11 + index % 3][index // 3] = bit

    free, upwards, column = [], True, size - 1
    while column > 0:
        column -= column == 6
        for row in range(size - 1, -1, -1) if upwards else range(size):
            free += [(row, c) for c in (column, column - 1) if grid[row][c] is None]
        upwards, column = not upwards, column - 2
    bits = [word >> shift & 1 for word in words for shift in range(7, -1, -1)]
    bits += [0] * (len(free) - len(bits))

    best = None
    for number, mask in enumerate(_MASKS):
        candidate = [row[:] for row in grid]
        for (row, c), bit in zip(free, bits):
            candidate[row][c] = bit ^ mask(row, c)
        information = _remainder(number, 0x537, 10) ^ 0x5412  # level M is 00
        for places in formats:
            for index, (row, c) in enumerate(places):
                candidate[row][c] = information >> (14 - index) & 1
        score = _penalty(candidate)
        if best is None or score < best[0]:
            best = score, candidate
    return best[1]


def svg_path(text: str) -> tuple[int, str]:
    """Size in modules and the path of all dark ones."""
    grid = matrix(text)
    return len(grid), "".join(
        f"M{column} {row}h1v1h-1z"
        for row, line in enumerate(grid) for column, dark in enumerate(line) if dark
    )
