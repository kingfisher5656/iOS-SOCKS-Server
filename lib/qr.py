"""Pure-stdlib ISO/IEC 18004 QR Code encoder (Byte mode, Versions 1-6, ECC Level M).

Generates compact, crisp inline SVG QR codes with zero external dependencies
(works identically in a-Shell, a-Shell mini, Pythonista, and desktop Python).
"""

# GF(256) arithmetic with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        factor = [1, _GF_EXP[i]]
        nxt = [0] * (len(poly) + 1)
        for j, a in enumerate(poly):
            for k, b in enumerate(factor):
                nxt[j + k] ^= _gf_mul(a, b)
        poly = nxt
    return poly


def _rs_remainder(data: bytes | list[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    rem = [0] * ec_count
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor:
            for i in range(ec_count):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


# QR Version specs for Error Correction Level M (format EC bits = 00):
# version -> (total_codewords, ec_per_block, num_blocks, alignment_centers)
# All Versions 1-6 at Level M have uniform block sizes (1 or 2 equal blocks).
_VERSION_M: dict[int, tuple[int, int, int, tuple[int, ...]]] = {
    1: (26, 10, 1, ()),              # 16 data bytes
    2: (44, 16, 1, (6, 18)),         # 28 data bytes
    3: (70, 26, 1, (6, 22)),         # 44 data bytes
    4: (100, 18, 2, (6, 26)),        # 64 data bytes (2 blocks x 32 data)
    5: (134, 24, 2, (6, 30)),        # 86 data bytes (2 blocks x 43 data)
    6: (172, 16, 4, (6, 34)),        # 108 data bytes (4 blocks x 27 data)
}

_MASKS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: ((r // 2) + (c // 3)) % 2 == 0,
    lambda r, c: ((r * c) % 2) + ((r * c) % 3) == 0,
    lambda r, c: (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
    lambda r, c: (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
)


def _pick_version(byte_len: int) -> int:
    # Byte mode overhead: 4-bit mode (0100) + 8-bit length (for V1-V9) = 12 bits = 1.5 bytes -> 2 bytes min
    needed = byte_len + 2
    for ver in sorted(_VERSION_M):
        total, ec_per, blocks, _ = _VERSION_M[ver]
        data_cap = total - ec_per * blocks
        if needed <= data_cap:
            return ver
    raise ValueError("Payload too long for QR code (%d bytes)" % byte_len)


def _encode_codewords(payload: bytes, version: int) -> list[int]:
    total, ec_per, num_blocks, _ = _VERSION_M[version]
    data_cap = total - ec_per * num_blocks

    # Bit stream: mode 0100 (Byte) + 8-bit char count + payload bytes
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0100, 4)
    push(len(payload), 8)
    for b in payload:
        push(b, 8)

    # Terminator (up to 4 zero bits) + pad to byte boundary
    cap_bits = data_cap * 8
    term = min(4, cap_bits - len(bits))
    push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_bytes = []
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i : i + 8]:
            byte = (byte << 1) | b
        data_bytes.append(byte)

    pad_cycle = (0xEC, 0x11)
    p = 0
    while len(data_bytes) < data_cap:
        data_bytes.append(pad_cycle[p])
        p ^= 1

    # Split into equal data blocks, compute RS ECC per block, and interleave
    block_size = data_cap // num_blocks
    data_blocks = [
        data_bytes[i * block_size : (i + 1) * block_size]
        for i in range(num_blocks)
    ]
    ec_blocks = [_rs_remainder(blk, ec_per) for blk in data_blocks]

    out: list[int] = []
    for col in range(block_size):
        for blk in data_blocks:
            out.append(blk[col])
    for col in range(ec_per):
        for blk in ec_blocks:
            out.append(blk[col])
    return out


def _place_function_patterns(size: int, align_centers: tuple[int, ...]) -> tuple[list[list[int]], list[list[bool]]]:
    grid = [[0] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_mod(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            reserved[r][c] = True

    # Finder patterns + 1-module white separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    set_mod(r, c, 1 if dark else 0)
                else:
                    set_mod(r, c, 0)

    # Timing patterns
    for i in range(8, size - 8):
        val = 1 if (i % 2 == 0) else 0
        set_mod(6, i, val)
        set_mod(i, 6, val)

    # Alignment patterns
    for ar in align_centers:
        for ac in align_centers:
            if reserved[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) in (0, 2)
                    set_mod(ar + dr, ac + dc, 1 if dark else 0)

    # Reserve format info areas (written after mask selection)
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
    for i in range(7):
        reserved[size - 1 - i][8] = True
    # Fixed dark module
    set_mod(size - 8, 8, 1)

    return grid, reserved


def _format_bits(mask_idx: int) -> int:
    """Compute 15-bit BCH(15,5) format info for EC Level M (00) + mask_idx."""
    data = (0b00 << 3) | mask_idx
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _write_format(grid: list[list[int]], mask_idx: int) -> None:
    size = len(grid)
    bits = _format_bits(mask_idx)

    # ISO/IEC 18004 Figure 25: bit 14 is MSB, bit 0 is LSB.
    def b(pos: int) -> int:
        return (bits >> pos) & 1

    # Copy 1 around top-left finder: (8,0)=bit14 .. (8,8)=bit7, (7,8)=bit6 .. (0,8)=bit0
    for i, c in enumerate((0, 1, 2, 3, 4, 5, 7, 8)):
        grid[8][c] = b(14 - i)
    for i, r in enumerate((7, 5, 4, 3, 2, 1, 0)):
        grid[r][8] = b(6 - i)

    # Copy 2 bottom-left & top-right: (size-1,8)=bit14 .. (size-7,8)=bit8, (8,size-8)=bit7 .. (8,size-1)=bit0
    for i in range(7):
        grid[size - 1 - i][8] = b(14 - i)
    for i in range(8):
        grid[8][size - 8 + i] = b(7 - i)


def _place_data(grid: list[list[int]], reserved: list[list[bool]], codewords: list[int]) -> None:
    size = len(grid)
    bit_idx = 0
    total_bits = len(codewords) * 8

    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    if bit_idx < total_bits:
                        b = (codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1
                    else:
                        b = 0
                    grid[r][c] = b
                    bit_idx += 1
        col -= 2
        upward = not upward


def _penalty(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0
    # Rule 1: 5+ consecutive same-color modules in rows/cols
    for r in range(size):
        run = 1
        for c in range(1, size):
            if grid[r][c] == grid[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(size):
        run = 1
        for r in range(1, size):
            if grid[r][c] == grid[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)

    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3

    # Rule 3: finder-like patterns
    pat1 = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    pat2 = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    for r in range(size):
        row = tuple(grid[r])
        for c in range(size - 10):
            seg = row[c : c + 11]
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(size):
        col = tuple(grid[r][c] for r in range(size))
        for r in range(size - 10):
            seg = col[r : r + 11]
            if seg == pat1 or seg == pat2:
                score += 40

    # Rule 4: dark ratio balance
    dark = sum(sum(row) for row in grid)
    pct = (dark * 100) // (size * size)
    score += (abs(pct - 50) // 5) * 10
    return score


def make_matrix(text: str) -> list[list[int]]:
    """Encode `text` (UTF-8) into a square 0/1 QR matrix (ECC Level M)."""
    payload = text.encode("utf-8")
    ver = _pick_version(len(payload))
    size = 17 + 4 * ver
    _, _, _, align = _VERSION_M[ver]
    codewords = _encode_codewords(payload, ver)

    base_grid, reserved = _place_function_patterns(size, align)
    _place_data(base_grid, reserved, codewords)

    best_grid = None
    best_score = 1 << 30
    for mask_idx, mask_fn in enumerate(_MASKS):
        cand = [row[:] for row in base_grid]
        for r in range(size):
            for c in range(size):
                if not reserved[r][c] and mask_fn(r, c):
                    cand[r][c] ^= 1
        _write_format(cand, mask_idx)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_grid = cand

    assert best_grid is not None
    return best_grid


def to_svg(text: str, border: int = 4) -> str:
    """Render `text` as a crisp, standalone SVG QR code."""
    matrix = make_matrix(text)
    size = len(matrix)
    total = size + border * 2
    parts: list[str] = []
    for r, row in enumerate(matrix):
        c = 0
        while c < size:
            if row[c]:
                start = c
                while c < size and row[c]:
                    c += 1
                parts.append("M%d,%dh%dv1h-%dz" % (start + border, r + border, c - start, c - start))
            else:
                c += 1
    path_d = "".join(parts)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">'
        '<rect width="100%%" height="100%%" fill="#ffffff"/>'
        '<path d="%s" fill="#000000"/>'
        "</svg>"
    ) % (total, total, path_d)
