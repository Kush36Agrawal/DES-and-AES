"""
benchmark.py - Performance evaluation of des.py and comparison with PyCryptodome.

For every message size 2^10 .. 2^26 bytes:
  * encrypt a random message with our DES (ECB, no padding: sizes are already
    multiples of the 8-byte block) and with Crypto.Cipher.DES (ECB),
  * check that both ciphertexts are byte-for-byte identical,
  * check that the library decrypts our ciphertext back to the plaintext,
  * record time, throughput and average time per block.

Outputs: results.csv, results_table.md, plot_time.png, plot_throughput.png

Usage:  python benchmark.py [max_exponent]      (default 26)
"""

import csv
import os
import platform
import statistics
import sys
import time

from Crypto.Cipher import DES as LibDES

import des

MIN_EXP = 10
MAX_EXP = int(sys.argv[1]) if len(sys.argv) > 1 else 26
MIN_TOTAL_TIME = 0.5     # repeat small sizes until at least this much time is spent
MAX_REPEATS = 5
KEY = bytes.fromhex("0f1571c947d9e859")


def time_it(fn, data):
    """Return (median seconds, result). Small inputs are repeated for stability."""
    times = []
    total = 0.0
    result = None
    while len(times) < MAX_REPEATS and (not times or total < MIN_TOTAL_TIME):
        t0 = time.perf_counter()
        result = fn(data)
        dt = time.perf_counter() - t0
        times.append(dt)
        total += dt
    return statistics.median(times), result, len(times)


def main():
    des.self_test()
    ours = des.DES(KEY)
    lib = LibDES.new(KEY, LibDES.MODE_ECB)

    print(f"Python {platform.python_version()} on {platform.machine()} / {platform.system()}")
    header = (f"{'size':>12} {'blocks':>9} | {'ours (s)':>10} {'MB/s':>7} {'us/blk':>7} | "
              f"{'lib (s)':>10} {'MB/s':>8} {'us/blk':>7} | {'speedup':>8} match")
    print(header)
    print("-" * len(header))

    rows = []
    for e in range(MIN_EXP, MAX_EXP + 1):
        size = 1 << e
        blocks = size // 8
        msg = os.urandom(size)

        t_ours, ct_ours, n_ours = time_it(lambda m: ours.encrypt(m, pad=False), msg)
        t_lib, ct_lib, n_lib = time_it(lib.encrypt, msg)

        match = ct_ours == ct_lib and lib.decrypt(ct_ours) == msg
        if not match:
            raise SystemExit(f"MISMATCH at 2^{e} bytes")

        row = {
            "exp": e,
            "bytes": size,
            "blocks": blocks,
            "ours_s": t_ours,
            "ours_MBps": size / t_ours / 1e6,
            "ours_us_per_block": t_ours / blocks * 1e6,
            "ours_runs": n_ours,
            "lib_s": t_lib,
            "lib_MBps": size / t_lib / 1e6,
            "lib_us_per_block": t_lib / blocks * 1e6,
            "lib_runs": n_lib,
            "speedup": t_ours / t_lib,
            "match": match,
        }
        rows.append(row)
        print(f"{'2^%d' % e:>12} {blocks:>9} | {t_ours:>10.4f} {row['ours_MBps']:>7.3f} "
              f"{row['ours_us_per_block']:>7.2f} | {t_lib:>10.6f} {row['lib_MBps']:>8.1f} "
              f"{row['lib_us_per_block']:>7.4f} | {row['speedup']:>7.0f}x {match}", flush=True)

    # Also confirm with PKCS#7 padding on an odd-length message
    from Crypto.Util.Padding import pad
    odd = os.urandom(12345)
    assert ours.encrypt(odd) == lib.encrypt(pad(odd, 8))
    assert ours.decrypt(ours.encrypt(odd)) == odd
    print("\nPadded (PKCS#7) 12345-byte message: ciphertexts identical, round trip OK")

    with open("results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    with open("results_table.md", "w") as f:
        f.write("| Size | Bytes | Blocks | Our time (s) | Our throughput (MB/s) | "
                "Our time/block (µs) | Library time (s) | Library throughput (MB/s) | "
                "Library time/block (µs) | Library speed-up | Same ciphertext |\n")
        f.write("|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|:-:|\n")
        for r in rows:
            f.write(f"| 2^{r['exp']} | {r['bytes']:,} | {r['blocks']:,} | {r['ours_s']:.4f} | "
                    f"{r['ours_MBps']:.3f} | {r['ours_us_per_block']:.2f} | {r['lib_s']:.6f} | "
                    f"{r['lib_MBps']:.1f} | {r['lib_us_per_block']:.4f} | {r['speedup']:.0f}× | "
                    f"{'✔' if r['match'] else '✘'} |\n")

    make_plots(rows)
    print("Wrote results.csv, results_table.md, plot_time.png, plot_throughput.png")


def make_plots(rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    OURS, LIB = "#257de0", "#f47230"          # categorical slots 1 and 2
    INK, INK2, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"
    x = [r["bytes"] for r in rows]

    def style(ax, title, ylabel):
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
        ax.set_title(title, loc="left", color=INK, fontsize=12, fontweight="bold")
        ax.set_xlabel("Message size (bytes)", color=INK2)
        ax.set_ylabel(ylabel, color=INK2)
        ax.grid(True, which="major", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for s in ("left", "bottom"):
            ax.spines[s].set_color("#bdbdbd")
        ax.tick_params(colors=INK2)
        ax.set_xticks(x[::2])
        ax.set_xticklabels([f"$2^{{{r['exp']}}}$" for r in rows[::2]])
        ax.legend(frameon=False, labelcolor=INK, loc="best")

    # 1. Encryption time vs size
    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=150)
    ax.plot(x, [r["ours_s"] for r in rows], color=OURS, lw=2, marker="o", ms=5,
            label="Our DES (pure Python)")
    ax.plot(x, [r["lib_s"] for r in rows], color=LIB, lw=2, marker="o", ms=5,
            label="PyCryptodome DES (C)")
    for r, key, col in ((rows[-1], "ours_s", OURS), (rows[-1], "lib_s", LIB)):
        ax.annotate(f"{r[key]:.3g} s", (r["bytes"], r[key]), textcoords="offset points",
                    xytext=(-6, 8), ha="right", color=INK, fontsize=9)
    style(ax, "DES-ECB encryption time vs message size", "Time (s, log scale)")
    fig.tight_layout()
    fig.savefig("plot_time.png")
    plt.close(fig)

    # 2. Throughput vs size
    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=150)
    ax.plot(x, [r["ours_MBps"] for r in rows], color=OURS, lw=2, marker="o", ms=5,
            label="Our DES (pure Python)")
    ax.plot(x, [r["lib_MBps"] for r in rows], color=LIB, lw=2, marker="o", ms=5,
            label="PyCryptodome DES (C)")
    style(ax, "DES-ECB encryption throughput vs message size", "Throughput (MB/s, log scale)")
    ax.set_ylim(0.1, max(r["lib_MBps"] for r in rows) * 3)
    fig.tight_layout()
    fig.savefig("plot_throughput.png")
    plt.close(fig)


if __name__ == "__main__":
    main()
