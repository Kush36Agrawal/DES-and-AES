"""
des.py - Data Encryption Standard (FIPS 46-3) implemented from scratch.

No cryptographic library is used. Every stage of DES is written out:

    Plaintext side                      Key side
    --------------                      --------
    1. Initial Permutation (IP)         a. Permuted Choice 1 (PC-1): 64 -> 56 bits
    2. 16 Feistel rounds, each:         b. Split into C0 / D0 (28 bits each)
         R -> Expansion E (32 -> 48)    c. Per round: circular left shift of C and D
         XOR with round subkey K_i      d. Permuted Choice 2 (PC-2): 56 -> 48 bits
         S-boxes (48 -> 32)                = subkey K_i
         P-box permutation (32 -> 32)
         L_new = R, R_new = L XOR f(R, K_i)
    3. 32-bit swap
    4. Final Permutation (IP^-1)

Decryption is the same algorithm with the 16 subkeys used in reverse order.

Bit numbering follows the standard: bit 1 is the most significant (left-most)
bit of a block. All tables below are copied from FIPS 46-3 / Stallings Ch. 4.

Speed note
----------
A naive bit-by-bit permutation (loop over 64 positions) is very slow in Python.
Each permutation table is therefore compiled once, at import time, into
byte-indexed lookup tables: the output is the OR of one lookup per input byte.
This is the *same* permutation, just evaluated 8 bits at a time. The slow,
literal version (`permute_bitwise`) is kept and checked against the fast one
in `self_test()`.
"""

from __future__ import annotations

# --------------------------------------------------------------------------- #
#  Standard DES tables (1-indexed bit positions, bit 1 = MSB)                  #
# --------------------------------------------------------------------------- #

# Initial Permutation: 64 -> 64
IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

# Final Permutation = IP^-1: 64 -> 64
FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41,  9, 49, 17, 57, 25,
]

# Expansion permutation E: 32 -> 48 (16 bits are duplicated)
E = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1,
]

# P-box (straight permutation) applied to the S-box output: 32 -> 32
P = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
]

# Permuted Choice 1: 64 -> 56 (drops the 8 parity bits 8, 16, ..., 64)
PC1 = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
]

# Permuted Choice 2 (contraction permutation): 56 -> 48
PC2 = [
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

# Number of circular left shifts applied to C and D before each round
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# The eight S-boxes. S[i][row][col] -> 4-bit value
S_BOXES = [
    # S1
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    # S2
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    # S3
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    # S4
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    # S5
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    # S6
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    # S7
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    # S8
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


# --------------------------------------------------------------------------- #
#  Generic permutation helpers                                                #
# --------------------------------------------------------------------------- #

def permute_bitwise(value: int, table: list[int], in_bits: int) -> int:
    """Reference (slow) permutation: output bit k = input bit table[k].

    Positions are 1-indexed from the MSB, exactly as printed in the standard.
    """
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _compile_permutation(table: list[int], in_bits: int):
    """Turn a permutation table into per-input-byte lookup tables.

    Returns a list of (shift, lut) pairs. For an input x, the permuted output
    is  OR over pairs of  lut[(x >> shift) & 0xFF].
    Each lut[v] holds the output bits produced by input byte value v alone.
    Works for in_bits that are a multiple of 4 (pads the last chunk if 28/56).
    """
    out_bits = len(table)
    n_chunks = (in_bits + 7) // 8
    pairs = []
    for c in range(n_chunks):
        # input bit positions (1-indexed) covered by this chunk
        first = c * 8 + 1
        last = min(first + 7, in_bits)
        width = last - first + 1
        shift = in_bits - last
        lut = [0] * (1 << width)
        for v in range(1 << width):
            out = 0
            for k, pos in enumerate(table):
                if first <= pos <= last:
                    bit = (v >> (last - pos)) & 1
                    out |= bit << (out_bits - 1 - k)
            lut[v] = out
        pairs.append((shift, (1 << width) - 1, lut))
    return pairs


def _make_permuter(table: list[int], in_bits: int):
    pairs = _compile_permutation(table, in_bits)

    def permuter(x: int) -> int:
        out = 0
        for shift, mask, lut in pairs:
            out |= lut[(x >> shift) & mask]
        return out

    permuter.pairs = pairs  # exposed so the hot loop can inline the lookups
    return permuter


# Fast permutation functions (identical results to permute_bitwise)
initial_permutation = _make_permuter(IP, 64)
final_permutation = _make_permuter(FP, 64)
expansion_permutation = _make_permuter(E, 32)
p_box_permutation = _make_permuter(P, 32)
permuted_choice_1 = _make_permuter(PC1, 64)
permuted_choice_2 = _make_permuter(PC2, 56)


# --------------------------------------------------------------------------- #
#  S-box substitution                                                          #
# --------------------------------------------------------------------------- #

def _flatten_sbox(box):
    """Index an S-box directly by its 6-bit input b1..b6.

    Row    = b1 b6 (outer bits), Column = b2 b3 b4 b5 (inner bits).
    """
    flat = [0] * 64
    for six in range(64):
        row = ((six >> 4) & 0b10) | (six & 1)
        col = (six >> 1) & 0xF
        flat[six] = box[row][col]
    return flat


S_FLAT = [_flatten_sbox(b) for b in S_BOXES]


def sbox_substitution(x48: int) -> int:
    """48 -> 32 bits: split into eight 6-bit groups, each through its S-box."""
    out = 0
    for i in range(8):
        six = (x48 >> (42 - 6 * i)) & 0x3F
        out = (out << 4) | S_FLAT[i][six]
    return out


# --------------------------------------------------------------------------- #
#  Round function f and key schedule                                           #
# --------------------------------------------------------------------------- #

def feistel_f(r32: int, subkey48: int) -> int:
    """DES round function f(R, K) = P( S( E(R) XOR K ) )."""
    expanded = expansion_permutation(r32)        # 32 -> 48
    mixed = expanded ^ subkey48                  # key mixing
    substituted = sbox_substitution(mixed)       # 48 -> 32 (confusion)
    return p_box_permutation(substituted)        # 32 -> 32 (diffusion)


def _rotl28(x: int, n: int) -> int:
    """Circular left shift of a 28-bit half-key."""
    return ((x << n) | (x >> (28 - n))) & 0x0FFFFFFF


def key_schedule(key64: int) -> list[int]:
    """Generate the sixteen 48-bit round subkeys K1..K16."""
    k56 = permuted_choice_1(key64)               # 64 -> 56, parity bits dropped
    c = (k56 >> 28) & 0x0FFFFFFF
    d = k56 & 0x0FFFFFFF
    subkeys = []
    for shift in SHIFTS:
        c = _rotl28(c, shift)
        d = _rotl28(d, shift)
        subkeys.append(permuted_choice_2((c << 28) | d))   # 56 -> 48
    return subkeys


# --------------------------------------------------------------------------- #
#  Block encryption / decryption                                               #
# --------------------------------------------------------------------------- #

def des_block(block64: int, subkeys: list[int]) -> int:
    """Run one 64-bit block through DES with the given subkey order.

    Pass subkeys in order K1..K16 to encrypt, reversed to decrypt.
    """
    x = initial_permutation(block64)
    left, right = x >> 32, x & 0xFFFFFFFF
    for k in subkeys:                            # 16 Feistel rounds
        left, right = right, left ^ feistel_f(right, k)
    preoutput = (right << 32) | left             # 32-bit swap
    return final_permutation(preoutput)


def des_block_trace(block64: int, subkeys: list[int]) -> list[tuple]:
    """Same as des_block but records (stage, K_i, L_i, R_i) for every round."""
    rows = []
    x = initial_permutation(block64)
    left, right = x >> 32, x & 0xFFFFFFFF
    rows.append(("IP", None, left, right))
    for i, k in enumerate(subkeys, 1):
        left, right = right, left ^ feistel_f(right, k)
        rows.append((str(i), k, left, right))
    out = final_permutation((right << 32) | left)
    rows.append(("IP^-1", None, out >> 32, out & 0xFFFFFFFF))
    return rows


# --------------------------------------------------------------------------- #
#  Fast bulk path (same algorithm, lookups inlined for speed in CPython)       #
# --------------------------------------------------------------------------- #

def _crypt_blocks(data: bytes, subkeys: list[int]) -> bytes:
    """Process len(data)/8 blocks in ECB order. Used by encrypt()/decrypt().

    This is des_block() with the permuter calls unrolled so that Python does
    not pay a function call per lookup. It is verified against des_block().
    """
    (ip0, ip1, ip2, ip3, ip4, ip5, ip6, ip7) = [p[2] for p in initial_permutation.pairs]
    (fp0, fp1, fp2, fp3, fp4, fp5, fp6, fp7) = [p[2] for p in final_permutation.pairs]
    (e0, e1, e2, e3) = [p[2] for p in expansion_permutation.pairs]
    (p0, p1, p2, p3) = [p[2] for p in p_box_permutation.pairs]
    s1, s2, s3, s4, s5, s6, s7, s8 = S_FLAT

    out = bytearray(len(data))
    from_bytes = int.from_bytes
    for off in range(0, len(data), 8):
        b = from_bytes(data[off:off + 8], "big")
        # Initial permutation
        x = (ip0[b >> 56] | ip1[(b >> 48) & 255] | ip2[(b >> 40) & 255] |
             ip3[(b >> 32) & 255] | ip4[(b >> 24) & 255] | ip5[(b >> 16) & 255] |
             ip6[(b >> 8) & 255] | ip7[b & 255])
        L = x >> 32
        R = x & 0xFFFFFFFF
        for k in subkeys:
            # Expansion E (32 -> 48) and key mixing
            t = (e0[R >> 24] | e1[(R >> 16) & 255] | e2[(R >> 8) & 255] | e3[R & 255]) ^ k
            # S-boxes (48 -> 32)
            s = ((s1[t >> 42] << 28) | (s2[(t >> 36) & 63] << 24) |
                 (s3[(t >> 30) & 63] << 20) | (s4[(t >> 24) & 63] << 16) |
                 (s5[(t >> 18) & 63] << 12) | (s6[(t >> 12) & 63] << 8) |
                 (s7[(t >> 6) & 63] << 4) | s8[t & 63])
            # P-box (32 -> 32) and Feistel XOR / swap
            L, R = R, L ^ (p0[s >> 24] | p1[(s >> 16) & 255] | p2[(s >> 8) & 255] | p3[s & 255])
        # 32-bit swap, then final permutation IP^-1
        y = (R << 32) | L
        c = (fp0[y >> 56] | fp1[(y >> 48) & 255] | fp2[(y >> 40) & 255] |
             fp3[(y >> 32) & 255] | fp4[(y >> 24) & 255] | fp5[(y >> 16) & 255] |
             fp6[(y >> 8) & 255] | fp7[y & 255])
        out[off:off + 8] = c.to_bytes(8, "big")
    return bytes(out)


# --------------------------------------------------------------------------- #
#  Public API: byte strings, ECB mode, PKCS#7 padding                         #
# --------------------------------------------------------------------------- #

BLOCK_SIZE = 8


def pkcs7_pad(data: bytes, block: int = BLOCK_SIZE) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block: int = BLOCK_SIZE) -> bytes:
    n = data[-1]
    if not 1 <= n <= block or data[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return data[:-n]


class DES:
    """DES in ECB mode. `key` is 8 bytes (parity bits are ignored)."""

    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be 8 bytes")
        self.subkeys = key_schedule(int.from_bytes(key, "big"))
        self.subkeys_rev = self.subkeys[::-1]

    def encrypt_block(self, block: bytes) -> bytes:
        return des_block(int.from_bytes(block, "big"), self.subkeys).to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        return des_block(int.from_bytes(block, "big"), self.subkeys_rev).to_bytes(8, "big")

    def encrypt(self, plaintext: bytes, pad: bool = True) -> bytes:
        data = pkcs7_pad(plaintext) if pad else plaintext
        if len(data) % 8:
            raise ValueError("data length must be a multiple of 8 when pad=False")
        return _crypt_blocks(data, self.subkeys)

    def decrypt(self, ciphertext: bytes, pad: bool = True) -> bytes:
        if len(ciphertext) % 8:
            raise ValueError("ciphertext length must be a multiple of 8")
        data = _crypt_blocks(ciphertext, self.subkeys_rev)
        return pkcs7_unpad(data) if pad else data


# --------------------------------------------------------------------------- #
#  Self test                                                                   #
# --------------------------------------------------------------------------- #

def self_test() -> None:
    import os

    # 1. Fast permutations == literal bit-by-bit permutations
    for _ in range(200):
        v64 = int.from_bytes(os.urandom(8), "big")
        v32 = v64 >> 32
        v56 = v64 >> 8
        assert initial_permutation(v64) == permute_bitwise(v64, IP, 64)
        assert final_permutation(v64) == permute_bitwise(v64, FP, 64)
        assert final_permutation(initial_permutation(v64)) == v64
        assert expansion_permutation(v32) == permute_bitwise(v32, E, 32)
        assert p_box_permutation(v32) == permute_bitwise(v32, P, 32)
        assert permuted_choice_1(v64) == permute_bitwise(v64, PC1, 64)
        assert permuted_choice_2(v56) == permute_bitwise(v56, PC2, 56)

    # 2. Each S-box row is a permutation of 0..15
    for box in S_BOXES:
        for row in box:
            assert sorted(row) == list(range(16))

    # 3. Known-answer tests
    vectors = [
        # (key, plaintext, ciphertext)
        ("0f1571c947d9e859", "02468aceeca86420", "da02ce3a89ecac3b"),  # Stallings
        ("133457799bbcdff1", "0123456789abcdef", "85e813540f0ab405"),  # classic
        ("0000000000000000", "0000000000000000", "8ca64de9c1b123a7"),
        ("ffffffffffffffff", "ffffffffffffffff", "7359b2163e4edc58"),
    ]
    for k, p, c in vectors:
        d = DES(bytes.fromhex(k))
        assert d.encrypt_block(bytes.fromhex(p)).hex() == c, (k, p)
        assert d.decrypt_block(bytes.fromhex(c)).hex() == p, (k, p)
        assert d.encrypt(bytes.fromhex(p), pad=False).hex() == c   # bulk path

    # 4. Round trip on random data of odd length
    key = os.urandom(8)
    msg = os.urandom(1001)
    d = DES(key)
    assert d.decrypt(d.encrypt(msg)) == msg


if __name__ == "__main__":
    self_test()
    print("All self-tests passed.\n")

    key = bytes.fromhex("0f1571c947d9e859")
    pt = bytes.fromhex("02468aceeca86420")
    d = DES(key)
    ct = d.encrypt_block(pt)
    print(f"Key        : {key.hex()}")
    print(f"Plaintext  : {pt.hex()}")
    print(f"Ciphertext : {ct.hex()}")
    print(f"Decrypted  : {d.decrypt_block(ct).hex()}\n")

    def six_bit_hex(k48: int) -> str:
        # Stallings prints subkeys as eight 6-bit groups, each as a hex byte
        return "".join(f"{(k48 >> (42 - 6 * i)) & 0x3F:02x}" for i in range(8))

    print(f"{'Round':>6}  {'K_i':<16}  {'L_i':<8}  {'R_i':<8}")
    for stage, k, l, r in des_block_trace(int.from_bytes(pt, "big"), d.subkeys):
        ks = six_bit_hex(k) if k is not None else ""
        print(f"{stage:>6}  {ks:<16}  {l:08x}  {r:08x}")
