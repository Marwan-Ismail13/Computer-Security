"""Factor a weak RSA modulus n = p*q (the MITM's cryptanalysis step).

Order of attack:
  1. yafu, if the binary is on PATH or next to the app  -> fast even for 256-bit
  2. a small built-in fallback (trial division, Fermat, Pollard's rho) -> only
     good for small moduli, used by the automated tests when yafu is absent.

yafu (Yet Another Factoring Utility) is a separate program; download it once and
put yafu / yafu-x64(.exe) next to SecureVoice, or on your PATH.
"""
from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

YAFU_NAMES = ["yafu", "yafu-x64", "yafu-x64.exe", "yafu.exe", "yafu-Win64.exe"]


def _app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent.parent


def find_yafu() -> str | None:
    for name in YAFU_NAMES:
        hit = shutil.which(name)
        if hit:
            return hit
    for base in (_app_dir(), Path.cwd(), _app_dir() / "yafu"):
        for name in YAFU_NAMES:
            cand = base / name
            if cand.exists():
                return str(cand)
    return None


def _run_yafu(path: str, n: int, log: Callable[[str], None]) -> tuple[int, int] | None:
    kwargs: dict = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000           # CREATE_NO_WINDOW
    log(f"running yafu on a {n.bit_length()}-bit modulus ...")
    try:
        proc = subprocess.run([path, f"factor({n})"], capture_output=True, text=True,
                              timeout=1800, cwd=_app_dir(), **kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        log(f"yafu could not run ({exc}); falling back to the built-in factorer")
        return None
    out = proc.stdout + "\n" + proc.stderr
    primes = [int(m) for m in re.findall(r"\bP\d+\s*=\s*(\d+)", out)]
    primes += [int(m) for m in re.findall(r"\bfactor\s*[:=]\s*(\d+)", out, re.I)]
    for f in primes:
        if 1 < f < n and n % f == 0:
            return f, n // f
    log("yafu ran but no factor was parsed from its output")
    return None


def _fermat(n: int, steps: int = 200_000) -> tuple[int, int] | None:
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def _pollard_rho(n: int, budget: int = 8_000_000) -> int | None:
    if n % 2 == 0:
        return 2
    import random
    for _ in range(12):
        x = random.randrange(2, n - 1)
        y, c, d = x, random.randrange(1, n - 1), 1
        count = 0
        while d == 1 and count < budget:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            count += 1
        if 1 < d < n:
            return d
    return None


def _fallback(n: int, log: Callable[[str], None]) -> tuple[int, int] | None:
    for p in range(2, 100000):
        if n % p == 0:
            return p, n // p
    fer = _fermat(n)                                   # close primes factor instantly
    if fer:
        return fer
    d = _pollard_rho(n)
    if d:
        return d, n // d
    log(f"built-in factorer gave up on a {n.bit_length()}-bit modulus - this needs yafu")
    return None


def factor(n: int, log: Callable[[str], None] | None = None) -> tuple[int, int]:
    """Return two factors p, q of n (p*q == n), raising if neither engine succeeds."""
    say = log or (lambda t: None)
    start = time.perf_counter()
    yafu = find_yafu()
    result = _run_yafu(yafu, n, say) if yafu else None
    if result is None:
        if not yafu:
            say("yafu not found; trying the built-in factorer (works only for small keys)")
        result = _fallback(n, say)
    if result is None:
        raise RuntimeError("could not factor the modulus (install yafu for 256-bit keys)")
    p, q = result
    say(f"factored in {time.perf_counter() - start:.2f} s: n = p x q")
    return p, q
