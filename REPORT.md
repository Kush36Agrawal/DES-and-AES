# DES: Implementation, Performance Evaluation and Library Comparison

**Files**

| File | Contents |
|---|---|
| `des.py` | DES written from scratch: tables, permutations, S-boxes, key schedule, 16-round Feistel network, ECB mode with PKCS#7 padding, self-tests |
| `benchmark.py` | Timing for message sizes 2^10 to 2^26 bytes, comparison with `Crypto.Cipher.DES`, table and plots |
| `results.csv`, `results_table.md` | Raw benchmark results |
| `plot_time.png`, `plot_throughput.png` | Plots |

**How to run**

```bash
python3 -m venv .venv && .venv/bin/pip install pycryptodome matplotlib
.venv/bin/python des.py          # self-tests + round-by-round trace of the textbook example
.venv/bin/python benchmark.py    # full benchmark (about 4 minutes; pass e.g. 20 to stop at 2^20)
```

Test machine: Apple M3, macOS, CPython 3.14.7, PyCryptodome 4.6.0.

---

## 3. DES Implementation

DES encrypts a **64-bit block** with a **64-bit key**, of which 56 bits are used (8 are parity bits). Apart from an initial and a final permutation, it is a **Feistel cipher** with 16 rounds. `des.py` uses no cryptographic library. All tables come from FIPS 46-3 (the same tables as Stallings, Ch. 4). Bit 1 is the most significant (left-most) bit, as in the standard.

```
         64-bit plaintext                         64-bit key
               │                                       │
     Initial Permutation (IP)                Permuted Choice 1 (64→56)
               │                                       │
      L0 (32) │ R0 (32)                         C0 (28) │ D0 (28)
               │                                       │
   ┌──── 16 rounds ──────────────┐      for i = 1..16: │
   │ L_i = R_{i-1}               │  K_i  rotate C, D left by SHIFTS[i]
   │ R_i = L_{i-1} ⊕ f(R_{i-1},K_i)│◄──── Permuted Choice 2 (56→48)
   └─────────────────────────────┘
               │
         32-bit swap (R16 ‖ L16)
               │
     Final Permutation (IP⁻¹)
               │
        64-bit ciphertext

  f(R, K) = P( S( E(R) ⊕ K ) )      E: 32→48,  S: 48→32,  P: 32→32
```

### 3.1 Initial permutation (IP): `IP`, `initial_permutation()`

This step reorders the 64 input bits according to the `IP` table: output bit *k* is input bit `IP[k]`. For example, output bit 1 is input bit 58. It has no cryptographic strength of its own, because it is fixed and public; it comes from 1970s hardware wiring. The result is split into a left half L0 and a right half R0 of 32 bits each.

### 3.2 16-round Feistel structure: `des_block()`

Each round applies

```
L_i = R_{i-1}
R_i = L_{i-1} XOR f(R_{i-1}, K_i)
```

Only the right half goes through the round function `f`. Its output is XORed into the left half (the substitution step), and the halves are then exchanged (the permutation step). Decryption therefore runs the same code with the subkeys reversed (K16 … K1). Because `X ⊕ f ⊕ f = X`, every round is undone, whether or not `f` is invertible (slides 43–49). After round 16 the halves are swapped one more time (`R16 ‖ L16`), which makes encryption and decryption symmetric.

```python
for k in subkeys:                                  # 16 rounds
    left, right = right, left ^ feistel_f(right, k)
preoutput = (right << 32) | left                   # 32-bit swap
return final_permutation(preoutput)
```

### 3.3 Expansion permutation (E): `E`, `expansion_permutation()`

This step takes the 32-bit right half to 48 bits so that it can be XORed with the 48-bit subkey. The 32 bits form eight 4-bit groups, and each group borrows the neighbouring bit on both sides. Bits 32 and 1 wrap around:

```
32 | 1  2  3  4 | 5        4 | 5  6  7  8 | 9     ...     28 | 29 30 31 32 | 1
```

16 of the 32 bits therefore appear twice. One input bit can then affect two S-boxes, which drives the **avalanche effect**.

### 3.4 Substitution using S-boxes: `S_BOXES`, `sbox_substitution()`

The 48-bit value `E(R) ⊕ K_i` is split into eight 6-bit groups, and group *j* goes through S-box *Sj* (4 rows × 16 columns of 4-bit values):

- **row** = outer bits b1 b6 (0–3)
- **column** = inner bits b2 b3 b4 b5 (0–15)

Example with S1: input `011011` → row `01` = 1, column `1101` = 13 → S1[1][13] = 5 = `0101`.

The eight 4-bit outputs form 32 bits. The S-boxes are the **only non-linear part of DES** and provide its **confusion**: without them DES would be a linear system that could be solved directly. The code turns each S-box into a 64-entry list indexed directly by the 6-bit value (`_flatten_sbox`), so the row/column split happens once, ahead of time. The self-test checks that every row is a permutation of 0–15.

### 3.5 Permutation using the P-box: `P`, `p_box_permutation()`

This is a fixed 32→32 bit reordering of the S-box output. The P-box spreads the 4 output bits of each S-box across 4 different S-boxes for the next round, which provides **diffusion**. Within two rounds every output bit depends on every input bit.

```python
def feistel_f(r32, subkey48):
    expanded    = expansion_permutation(r32)   # 32 -> 48
    mixed       = expanded ^ subkey48          # key mixing
    substituted = sbox_substitution(mixed)     # 48 -> 32 (confusion)
    return p_box_permutation(substituted)      # 32 -> 32 (diffusion)
```

### 3.6 Key schedule: `key_schedule()`

1. **Permuted Choice 1** (`PC1`, 64→56): drops the parity bits 8, 16, …, 64 and reorders the rest.
2. The key is split into two 28-bit halves, **C0** and **D0**.
3. For each round *i*, **C and D are each rotated left** (circular shift) by `SHIFTS[i] = 1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1`. The shifts total 28, so C16 = C0 and D16 = D0.
4. **Permuted Choice 2** (`PC2`, 56→48): the *contraction permutation*. It selects 48 of the 56 bits of `C_i ‖ D_i` and permutes them to give subkey **K_i**.

Each key bit is used in about 14 of the 16 subkeys, in a different position each time.

```python
k56 = permuted_choice_1(key64)
c, d = k56 >> 28, k56 & 0x0FFFFFFF
for shift in SHIFTS:
    c, d = rotl28(c, shift), rotl28(d, shift)
    subkeys.append(permuted_choice_2((c << 28) | d))
```

### 3.7 Final permutation (IP⁻¹): `FP`, `final_permutation()`

This is the inverse of IP, applied to `R16 ‖ L16`. The self-test checks `FP(IP(x)) == x` on random inputs.

### 3.8 Message-level use: ECB mode and padding

`DES(key).encrypt(data)` splits the message into 8-byte blocks and encrypts each one on its own (**ECB mode**, the same mode used for the library comparison). Messages whose length is not a multiple of 8 get **PKCS#7** padding, and `decrypt()` removes and checks it. The benchmark sizes 2^10…2^26 are already multiples of 8, so they are encrypted with `pad=False` and exactly 2^n bytes are measured.

### 3.9 Implementation note: table-driven permutations

A literal permutation loops over every output position, which is 64 Python operations for IP. DES needs IP, FP and 16 × (E + P) permutations per block, so this approach is very slow in Python. `des.py` therefore converts each permutation table once, at import time, into **byte-indexed lookup tables**. For each input byte position and each of its 256 values, it precomputes which output bits that byte sets. A permutation then becomes 4 (32-bit) or 8 (64-bit) lookups ORed together. The permutation itself is unchanged; it is just applied 8 bits at a time. The literal bit-by-bit version (`permute_bitwise`) is kept, and `self_test()` checks on random inputs that both versions give the same result for IP, FP, E, P, PC-1 and PC-2.

`_crypt_blocks()` is the bulk loop used for whole messages. It is `des_block()` with these lookups written inline, so that Python does not make a function call for each permutation. The known-answer tests run through both paths.

### 3.10 Correctness

**Known-answer tests** (`self_test()`; all pass):

| Key | Plaintext | Expected ciphertext | Source |
|---|---|---|---|
| `0f1571c947d9e859` | `02468aceeca86420` | `da02ce3a89ecac3b` | Stallings, slide 58 |
| `133457799bbcdff1` | `0123456789abcdef` | `85e813540f0ab405` | Classic worked example |
| `0000000000000000` | `0000000000000000` | `8ca64de9c1b123a7` | Standard test vector |
| `ffffffffffffffff` | `ffffffffffffffff` | `7359b2163e4edc58` | Standard test vector |

**Round-by-round trace.** Output of `python des.py` for the textbook example. It matches the table on slide 59 **exactly**, value for value (subkeys printed as eight 6-bit groups in hex, as in the slides):

```
 Round  K_i               L_i       R_i
    IP                    5a005a00  3cf03c0f
     1  1e030f03080d2930  3cf03c0f  bad22845
     2  0a31293432242318  bad22845  99e9b723
     3  23072318201d0c1d  99e9b723  0bae3b9e
     4  05261d3824311a20  0bae3b9e  42415649
     5  3325340136002c25  42415649  18b3fa41
     6  123a2d0d04262a1c  18b3fa41  9616fe23
     7  021f120b1c130611  9616fe23  67117cf2
     8  1c10372a2832002b  67117cf2  c11bfc09
     9  04292a380c341f03  c11bfc09  887fbc6c
    10  2703212607280403  887fbc6c  600f7e8b
    11  2826390c31261504  600f7e8b  f596506e
    12  12071c241a0a0f08  f596506e  738538b8
    13  300935393c0d100b  738538b8  c6a62c4e
    14  311e09231321182a  c6a62c4e  56b0bd75
    15  283d3e0227072528  56b0bd75  75e8fd8f
    16  2921080b13143025  75e8fd8f  25896490
 IP^-1                    da02ce3a  89ecac3b
```

Decryption with the reversed subkeys gives back `02468aceeca86420`, and a random 1001-byte message (which needs padding) round-trips correctly.

---

## 4. Performance Evaluation of DES

**Method.** For each size 2^10, 2^11, …, 2^26 bytes, a fresh random message is encrypted in ECB mode with a fixed key. The time is measured with `time.perf_counter()` around the encryption call only; key-schedule setup and generating the random data are not timed. Small sizes are repeated (up to 5 runs, until at least 0.5 s has been spent) and the **median** is reported. Large sizes run once.

- **Throughput** = bytes ÷ time (1 MB = 10^6 bytes)
- **Average time per block** = time ÷ (bytes ÷ 8)

### Results

| Size | Bytes | Blocks | Our time (s) | Our throughput (MB/s) | Our time/block (µs) | Library time (s) | Library throughput (MB/s) | Library time/block (µs) | Library speed-up | Same ciphertext |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|:-:|
| 2^10 | 1,024 | 128 | 0.0026 | 0.393 | 20.35 | 0.000029 | 35.7 | 0.2243 | 91× | ✔ |
| 2^11 | 2,048 | 256 | 0.0039 | 0.532 | 15.04 | 0.000054 | 38.2 | 0.2093 | 72× | ✔ |
| 2^12 | 4,096 | 512 | 0.0074 | 0.555 | 14.42 | 0.000103 | 39.6 | 0.2021 | 71× | ✔ |
| 2^13 | 8,192 | 1,024 | 0.0146 | 0.560 | 14.30 | 0.000207 | 39.5 | 0.2024 | 71× | ✔ |
| 2^14 | 16,384 | 2,048 | 0.0291 | 0.562 | 14.23 | 0.000414 | 39.6 | 0.2020 | 70× | ✔ |
| 2^15 | 32,768 | 4,096 | 0.0593 | 0.553 | 14.47 | 0.000825 | 39.7 | 0.2014 | 72× | ✔ |
| 2^16 | 65,536 | 8,192 | 0.1160 | 0.565 | 14.16 | 0.001615 | 40.6 | 0.1971 | 72× | ✔ |
| 2^17 | 131,072 | 16,384 | 0.2253 | 0.582 | 13.75 | 0.003198 | 41.0 | 0.1952 | 70× | ✔ |
| 2^18 | 262,144 | 32,768 | 0.4510 | 0.581 | 13.76 | 0.006518 | 40.2 | 0.1989 | 69× | ✔ |
| 2^19 | 524,288 | 65,536 | 0.9175 | 0.571 | 14.00 | 0.012796 | 41.0 | 0.1953 | 72× | ✔ |
| 2^20 | 1,048,576 | 131,072 | 1.8677 | 0.561 | 14.25 | 0.025807 | 40.6 | 0.1969 | 72× | ✔ |
| 2^21 | 2,097,152 | 262,144 | 3.7410 | 0.561 | 14.27 | 0.052492 | 40.0 | 0.2002 | 71× | ✔ |
| 2^22 | 4,194,304 | 524,288 | 7.8033 | 0.538 | 14.88 | 0.104779 | 40.0 | 0.1998 | 74× | ✔ |
| 2^23 | 8,388,608 | 1,048,576 | 15.6756 | 0.535 | 14.95 | 0.205961 | 40.7 | 0.1964 | 76× | ✔ |
| 2^24 | 16,777,216 | 2,097,152 | 30.3940 | 0.552 | 14.49 | 0.443058 | 37.9 | 0.2113 | 69× | ✔ |
| 2^25 | 33,554,432 | 4,194,304 | 61.0796 | 0.549 | 14.56 | 0.830055 | 40.4 | 0.1979 | 74× | ✔ |
| 2^26 | 67,108,864 | 8,388,608 | 120.4891 | 0.557 | 14.36 | 1.659929 | 40.4 | 0.1979 | 73× | ✔ |

![Encryption time vs message size](plot_time.png)

![Throughput vs message size](plot_throughput.png)

### How performance scales with input size

- **Time grows linearly with input size, O(n).** Each doubling of the message roughly doubles the time: 1.87 s at 1 MiB, 3.74 s at 2 MiB, … 120.5 s at 64 MiB. On the log–log plot this is a straight line with slope 1. This is expected: ECB encrypts every 8-byte block independently with the same fixed work (IP, 16 rounds of E / XOR / 8 S-box lookups / P, FP). Doubling the blocks doubles the work.
- **Time per block is constant at about 14–15 µs**, and throughput is flat at about **0.55 MB/s** (≈ 70,000 blocks/s) from 2^11 bytes up to 2^26 bytes. Message size has no effect on the per-block cost.
- **The smallest size is slightly worse** (20 µs/block and 0.39 MB/s at 2^10). With only 128 blocks, fixed costs are not averaged over much work: the function call, setting up local lookup tables, and allocating the output buffer.
- **No slowdown at large sizes.** At 64 MiB the input, output and lookup tables still fit easily in memory, and the lookup tables (a few hundred KB) stay in cache. Small variations such as 14.9 µs at 2^23 are measurement noise from a single run on a laptop.

The fixed cost per block is the whole story: total time ≈ (number of blocks) × 14.4 µs.

---

## 5. Comparison with a Library Implementation

**Library:** PyCryptodome 4.6.0, `Crypto.Cipher.DES.new(key, DES.MODE_ECB)`, with the same key, the same plaintexts and the same mode.

### Same ciphertext

For **all 17 message sizes**, the ciphertext from `des.py` was **byte-for-byte identical** to PyCryptodome's ("Same ciphertext" column). PyCryptodome's decryption of our ciphertext also gave back the original plaintext. The padded case was checked too: a 12,345-byte message encrypted with our PKCS#7 padding matched `DES.encrypt(Crypto.Util.Padding.pad(msg, 8))` exactly. Together with the known-answer tests, this shows the implementation is correct.

### Runtime comparison

| | Our DES (pure Python) | PyCryptodome (C) |
|---|--:|--:|
| Time per block | ≈ 14.4 µs | ≈ 0.20 µs |
| Throughput | ≈ 0.55 MB/s | ≈ 40 MB/s |
| 64 MiB message | 120.5 s | 1.66 s |
| Relative speed | 1× | **≈ 70–75× faster** |

Both scale linearly, and the two lines in the time plot are parallel. **The library's advantage is a constant factor (~72×), not a different growth rate.** Both do O(1) work per block.

### Why the library is faster

1. **Compiled C vs. interpreted Python.** PyCryptodome's DES core is C code compiled to machine instructions. In CPython, every `>>`, `&`, `|`, `^` and list index in our loop is an interpreted bytecode that checks object types and creates or frees integer objects. One DES block in our code runs about 300 such operations, which works out to roughly 50 ns per Python operation. In C the same operations are single CPU instructions on 32-bit registers.
2. **Fixed-width machine integers.** Python integers are arbitrary-precision heap objects. C uses native `uint32_t`, which costs nothing to create and fits in registers.
3. **Merged tables.** Optimised C implementations combine the S-box and P-box into eight "SP" tables of 32-bit words. This reduces a round to about 8 table lookups and XORs. They also implement IP/FP with a few swap-and-mask steps instead of table lookups.
4. **Per-call overhead is amortised in C.** The library processes the whole buffer in one C call. Our code runs one Python loop iteration per block and a `to_bytes` / `from_bytes` conversion per block.

PyCryptodome's DES is not one of the fastest DES implementations. It runs at about 40 MB/s, while bitsliced or hardware DES is far faster. This is because DES is a legacy algorithm that library authors do not optimise much. (AES, by contrast, has CPU instructions (AES-NI / ARMv8 Crypto) and runs at several GB/s.)

### Efficiency of our implementation

Within pure Python, the main gain came from the **table-driven permutations** (§3.9): the same DES built from the literal bit-by-bit `permute_bitwise` runs at about 0.085 MB/s on the same machine, so the table-driven version is about 6.5× faster. Further options would be merging S and P into SP-tables (fewer lookups, but the S-box and P-box steps would no longer be visible as separate stages, which the assignment asks to show), bitslicing, or running under PyPy or Cython. These would narrow the gap, but an interpreted implementation will not match compiled C.

### Summary

- Our DES is **correct**: it matches the textbook round-by-round trace, standard test vectors, and PyCryptodome on every message size.
- Both implementations scale **linearly** with message size, with a constant cost per block.
- The C library is about **72× faster** (≈ 40 MB/s vs ≈ 0.55 MB/s), because compiled native integer code avoids the interpreter's per-operation cost. The algorithmic work is the same.
- DES itself is obsolete for security: a 56-bit key can be brute-forced in about an hour at 10^13 decryptions/s (slide 63), which is why it was replaced by 3DES and then AES.
