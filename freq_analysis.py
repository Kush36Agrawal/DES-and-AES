# Part 6 - frequency analysis attack on Caesar cipher and on DES
# text: Alice's Adventures in Wonderland (Project Gutenberg #11)

import math
import sys
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import des

TEXT_FILE = sys.argv[1] if len(sys.argv) > 1 else "alice.txt"
CAESAR_KEY = 7
DES_KEY = bytes.fromhex("0f1571c947d9e859")
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# english letter frequencies in % (Lewand 2000)
ENGLISH = [8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153,
           0.772, 4.025, 2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056,
           2.758, 0.978, 2.360, 0.150, 1.974, 0.074]


def caesar(text, k):
    res = ""
    for ch in text:
        if ch.isupper() and ch.isascii():
            res += chr((ord(ch) - 65 + k) % 26 + 65)
        elif ch.islower() and ch.isascii():
            res += chr((ord(ch) - 97 + k) % 26 + 97)
        else:
            res += ch
    return res


def count_letters(text):
    counts = [0] * 26
    for ch in text.upper():
        if "A" <= ch <= "Z":
            counts[ord(ch) - 65] += 1
    return counts


def chi2_english(counts):
    n = sum(counts)
    chi = 0
    for i in range(26):
        expected = n * ENGLISH[i] / 100
        chi += (counts[i] - expected) ** 2 / expected
    return chi


def crack_caesar(ciphertext):
    # try every shift and keep the one that looks most like english
    counts = count_letters(ciphertext)
    scores = []
    for k in range(26):
        shifted = [counts[(i + k) % 26] for i in range(26)]
        scores.append(chi2_english(shifted))
    best = scores.index(min(scores))
    return best, scores


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def chi2_uniform(data):
    c = Counter(data)
    e = len(data) / 256
    return sum((c[b] - e) ** 2 / e for b in range(256))


# ---------------- Caesar ----------------
text = open(TEXT_FILE, encoding="utf-8").read()
n_letters = sum(count_letters(text))
print("text:", TEXT_FILE, len(text), "chars,", n_letters, "letters")

cipher = caesar(text, CAESAR_KEY)
print("\nciphertext:", cipher[:100].replace("\n", " "))

p_counts = count_letters(text)
c_counts = count_letters(cipher)

# simple guess: most common letter is E
top = c_counts.index(max(c_counts))
print("most common cipher letter:", ALPHABET[top], "-> key guess", (top - 4) % 26)

key, scores = crack_caesar(cipher)
print("chi2 attack -> key =", key, " chi2 =", round(scores[key], 1),
      " (2nd best:", round(sorted(scores)[1], 1), ")")

recovered = caesar(cipher, -key)
correct = sum(1 for a, b in zip(recovered, text) if a == b and a.isalpha())
print("recovered letters: %d/%d = %.2f%%" % (correct, n_letters, 100 * correct / n_letters))
print("decrypted:", recovered[:100].replace("\n", " "))

# ---------------- DES ----------------
plain = text.encode("utf-8")
d = des.DES(DES_KEY)
ct = d.encrypt(plain)  # ECB + PKCS7 padding
assert d.decrypt(ct) == plain

print("\nDES ciphertext:", len(ct), "bytes")
print("distinct bytes:  plain", len(set(plain)), " cipher", len(set(ct)))
print("most common byte: plain %.2f%%  cipher %.2f%%" % (
    100 * Counter(plain).most_common(1)[0][1] / len(plain),
    100 * Counter(ct).most_common(1)[0][1] / len(ct)))
print("entropy: plain %.3f  cipher %.3f bits/byte" % (entropy(plain), entropy(ct)))
print("chi2 vs uniform: plain %.0f  cipher %.1f  (df=255, crit. 293.2)" % (
    chi2_uniform(plain), chi2_uniform(ct)))

# same idea as before: map most common cipher byte -> most common plain byte etc.
c_rank = [b for b, _ in Counter(ct).most_common()]
p_rank = [b for b, _ in Counter(plain).most_common()]
mapping = {b: (p_rank[i] if i < len(p_rank) else 0) for i, b in enumerate(c_rank)}
hits = sum(1 for i in range(len(plain)) if mapping[ct[i]] == plain[i])
print("rank matching attack: %.2f%% bytes correct (random = %.2f%%)" % (
    100 * hits / len(plain), 100 / 256))

# also try the caesar attack directly on the ciphertext
k2, s2 = crack_caesar(ct.decode("latin-1"))
print("caesar attack on DES output: best chi2 = %.0f (vs %.0f for caesar)" % (s2[k2], scores[key]))

# ECB repeats identical blocks
blocks = [ct[i:i + 8] for i in range(0, len(ct), 8)]
print("\nrepeated blocks (ECB):", len(blocks) - len(set(blocks)), "of", len(blocks))
padded = des.pkcs7_pad(plain)
pblocks = Counter(padded[i:i + 8] for i in range(0, len(padded), 8))
print("most repeated:", [(b.decode(), n) for b, n in pblocks.most_common(3)])
print("chi2 vs uniform with unique blocks only: %.1f" % chi2_uniform(b"".join(set(blocks))))

# ---------------- plots ----------------
x = range(26)
plt.figure(figsize=(10, 4.5))
plt.bar([i - 0.2 for i in x], [100 * c / n_letters for c in p_counts], 0.4, label="plaintext")
plt.bar([i + 0.2 for i in x], [100 * c / n_letters for c in c_counts], 0.4,
        label="Caesar ciphertext (k=%d)" % CAESAR_KEY)
plt.xticks(x, list(ALPHABET))
plt.xlabel("letter")
plt.ylabel("frequency (%)")
plt.title("Letter frequencies - plaintext vs Caesar ciphertext")
plt.legend()
plt.tight_layout()
plt.savefig("plot_freq_caesar.png", dpi=150)
plt.close()

plt.figure(figsize=(10, 4))
colors = ["tab:orange" if k == key else "tab:blue" for k in x]
plt.bar(x, scores, color=colors)
plt.yscale("log")
plt.xticks(x)
plt.xlabel("shift k")
plt.ylabel("chi-squared (log)")
plt.title("Chi-squared vs English for each key (lowest = %d)" % key)
plt.tight_layout()
plt.savefig("plot_chi2_shifts.png", dpi=150)
plt.close()

pc, cc = Counter(plain), Counter(ct)
fig, ax = plt.subplots(2, 1, figsize=(10, 6), sharex=True, sharey=True)
ax[0].bar(range(256), [100 * pc[b] / len(plain) for b in range(256)], 1.0)
ax[0].set_title("plaintext bytes")
ax[1].bar(range(256), [100 * cc[b] / len(ct) for b in range(256)], 1.0, color="tab:orange")
ax[1].set_title("DES-ECB ciphertext bytes")
for a in ax:
    a.axhline(100 / 256, color="gray", ls="--", lw=1)
    a.set_ylabel("frequency (%)")
ax[1].set_xlabel("byte value")
plt.tight_layout()
plt.savefig("plot_freq_des.png", dpi=150)
plt.close()
