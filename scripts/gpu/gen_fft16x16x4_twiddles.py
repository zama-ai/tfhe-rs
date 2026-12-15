#!/usr/bin/env python3
"""Correctly rounded twiddle tables of the FFT16x16x4.

Every value is cos or sin of 2*pi*f for a rational f, reduced exactly to the first octant
(fractions), evaluated by its series in 70-digit decimal arithmetic and rounded once to the
nearest double (float(str), which is correctly rounded).

Rewrites, in place, under backends/tfhe-cuda-backend/cuda:
  src/fft/fft16x16x4_twiddles.cuh   tw_1024[15][64] and twisting_twiddles[513], and adds
                                    tw_1024_folded[15 * 64] after tw_1024 (or rewrites it);
  src/fft/fft16x16x4.cuh            the cos_c / sin_c literals of fft16x16x4_w64;
  tests_and_benchmarks/include/fft16x16x4_cpu_reference.h
                                    its copy of those literals, COS_C / SIN_C.

Usage (from any directory):
  python3 scripts/gpu/gen_fft16x16x4_twiddles.py
"""
import re
from decimal import Decimal, getcontext
from fractions import Fraction
from pathlib import Path

CUDA_DIR = Path(__file__).resolve().parents[2] / "backends" / "tfhe-cuda-backend" / "cuda"

getcontext().prec = 70
PI = Decimal(
    "3.14159265358979323846264338327950288419716939937510582097494459230781640628620899862803"
)
EPS = Decimal("1e-68")


def series(x):
    """cos and sin of x, |x| <= pi/4."""
    x2 = x * x
    c = s = Decimal(0)
    tc, ts = Decimal(1), x
    n = 0
    while abs(tc) > EPS or abs(ts) > EPS:
        c += tc
        s += ts
        tc = -tc * x2 / ((2 * n + 1) * (2 * n + 2))
        ts = -ts * x2 / ((2 * n + 2) * (2 * n + 3))
        n += 1
    return c, s


def cis_turns(f):
    """(cos 2*pi*f, sin 2*pi*f) as correctly rounded doubles, f a Fraction."""
    f = f - (f.numerator // f.denominator)  # into [0, 1)
    q = int(f * 4)
    r = f - Fraction(q, 4)
    swap = r > Fraction(1, 8)
    if swap:
        r = Fraction(1, 4) - r
    c, s = series(2 * PI * r.numerator / r.denominator)
    if swap:
        c, s = s, c
    for _ in range(q):
        c, s = -s, c
    return float(c), float(s)


def hexd(x):
    return float.hex(x)


def hexd_full_width(x):
    """hexd with a zero written as wide as the other values, so clang-format keeps the
    literal arrays three values a line."""
    return hexd(x).replace("0x0.0p+0", "0x0.0000000000000p+0")


def entry(z):
    return "{%s, %s}" % (hexd(z[0]), hexd(z[1]))


def tw_1024():
    return [[cis_turns(Fraction(-k * t, 1024)) for t in range(64)] for k in range(1, 16)]


def tw_1024_folded():
    # tw_1024[k-1][t] * conj(psi^t) = exp(-2*pi*i*k*t/1024) * exp(+2*pi*i*t/4096)
    return [[cis_turns(Fraction(-(4 * k - 1) * t, 4096)) for t in range(64)] for k in range(1, 16)]


def twisting():
    return [cis_turns(Fraction(-k, 4096)) for k in range(513)]


def w64():
    return [cis_turns(Fraction(c, 64)) for c in range(16)]


def rows_2d(name, rows, qualifiers):
    out = ["%s double2 %s[15][64] = {" % (qualifiers, name)]
    for k, row in enumerate(rows, start=1):
        out.append("    // k = %d  (row %d)" % (k, k - 1))
        out.append("    {")
        out += ["        %s," % entry(z) for z in row]
        out.append("    },")
    out.append("};")
    return "\n".join(out)


def main():
    tw_path = CUDA_DIR / "src" / "fft" / "fft16x16x4_twiddles.cuh"
    fft_path = CUDA_DIR / "src" / "fft" / "fft16x16x4.cuh"
    text = open(tw_path).read()

    # tw_1024
    head = "__device__ __constant__ double2 tw_1024[15][64] = {"
    start = text.index(head)
    end = text.index("#else", start)
    text = text[:start] + rows_2d("tw_1024", tw_1024(), "__device__ __constant__") + "\n" + text[end:]

    # tw_1024_folded, after the extern declaration of tw_1024
    marker = "extern __device__ __constant__ double2 tw_1024[15][64];\n#endif\n"
    folded_flat = [z for row in tw_1024_folded() for z in row]
    if "tw_1024_folded" not in text:
        block = [
            "",
            "// tw_1024_folded[64*(k-1) + tid]",
            "//     = tw_1024[k-1][tid] * conj(twisting_twiddles[tid])",
            "//     = exp(-2*pi*i * (4*k - 1) * tid / 4096), k=1..15, tid=0..63,",
            "// correctly rounded: the first-stage twiddle rows with the negacyclic twist",
            "// folded in, copied as they are to shared memory. Multiplying the two tables",
            "// at run time would add a rounding to the errors of both. Global memory: each",
            "// block reads the table once, the threads of a warp 32 different entries,",
            "// which constant memory would serialize.",
            "#ifdef FFT16X16X4_TWIDDLES_INSTANTIATE",
            "__device__ double2 tw_1024_folded[15 * 64] = {",
        ]
        block += ["    %s," % entry(z) for z in folded_flat]
        block += ["};", "#else", "extern __device__ double2 tw_1024_folded[15 * 64];", "#endif", ""]
        pos = text.index(marker) + len(marker)
        text = text[:pos] + "\n".join(block) + text[pos:]
    else:
        head_f = "__device__ double2 tw_1024_folded[15 * 64] = {"
        start = text.index(head_f)
        end = text.index("};", start) + 2
        body = [head_f] + ["    %s," % entry(z) for z in folded_flat] + ["};"]
        text = text[:start] + "\n".join(body) + text[end:]

    # twisting_twiddles: keep the k = 512 comment
    head = "__device__ __constant__ double2 twisting_twiddles[513] = {"
    start = text.index(head)
    end = text.index("#else", start)
    tw = twisting()
    body = [head] + ["    %s," % entry(z) for z in tw[:512]]
    body += [
        "    // k=512: psi_512 = exp(-i*pi/4) = (1/sqrt(2), -1/sqrt(2))",
        "    // self-reflected: make_double2(-t.y,-t.x) == t, so k=512 can use the",
        "    // reflected path without a special case, provided this entry exists in the",
        "    // table.",
        "    %s};" % entry(tw[512]),
    ]
    assert tw[512][0] == -tw[512][1]
    text = text[:start] + "\n".join(body) + "\n" + text[end:]
    open(tw_path, "w").write(text)

    # W64 literals
    fft = open(fft_path).read()
    vals = w64()

    def literal_block(name, xs):
        lines = ["  const double %s[16] = {" % name]
        for i in range(0, 16, 3):
            lines.append("      " + " ".join(hexd_full_width(x) + "," for x in xs[i:i + 3]))
        lines.append("  };")
        return "\n".join(lines)

    for name, xs in (("cos_c", [v[0] for v in vals]), ("sin_c", [v[1] for v in vals])):
        pat = re.compile(r"  const double %s\[16\] = \{.*?\n  \};" % name, re.S)
        assert len(pat.findall(fft)) == 1, name
        fft = pat.sub(lambda m: literal_block(name, xs), fft)
    open(fft_path, "w").write(fft)

    # The CPU reference's copy of the W64 literals
    ref_path = CUDA_DIR / "tests_and_benchmarks" / "include" / "fft16x16x4_cpu_reference.h"
    ref = open(ref_path).read()

    def ref_block(name, xs):
        lines = ["static const double %s[16] = {" % name]
        for i in range(0, 16, 3):
            lines.append("    " + " ".join(hexd_full_width(x) + "," for x in xs[i:i + 3]))
        lines.append("};")
        return "\n".join(lines)

    for name, xs in (("COS_C", [v[0] for v in vals]), ("SIN_C", [v[1] for v in vals])):
        pat = re.compile(r"static const double %s\[16\] = \{.*?\n\};" % name, re.S)
        assert len(pat.findall(ref)) == 1, name
        ref = pat.sub(lambda m: ref_block(name, xs), ref)
    open(ref_path, "w").write(ref)


if __name__ == "__main__":
    main()
