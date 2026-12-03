"""Tests for the weak RSA-256 proof-of-concept mode and the MITM's decryption."""
import os
import time

import pytest

from securevoice import factor as factoring
from securevoice import weakrsa
from securevoice.audio import make_test_wav
from securevoice.mitm import MITM, Route
from securevoice.node import WEAK_RSA, Node
from securevoice.protocol import WEAK_WRAP


# ---- weak RSA primitives -----------------------------------------------------
def test_keygen_wrap_unwrap_roundtrip():
    k = weakrsa.generate(256)
    assert 250 <= k.bits <= 256
    key = os.urandom(16)
    assert weakrsa.unwrap(weakrsa.wrap(key, k.n, k.e), k.n, k.d) == key


def test_modulus_too_small_to_wrap_is_rejected():
    k = weakrsa.generate(128)                 # 128-bit modulus can't hold a padded 16-byte key
    with pytest.raises(ValueError):
        weakrsa.wrap(os.urandom(16), k.n, k.e)


def test_public_key_serialization_roundtrip():
    k = weakrsa.generate(256)
    n, e = weakrsa.deserialize_public(weakrsa.serialize_public(k.n, k.e))
    assert (n, e) == (k.n, k.e)


def test_private_rebuilt_from_factors_matches():
    k = weakrsa.generate(256)
    assert weakrsa.private_from_factors(k.n, k.e, k.p, k.q) == k.d


# ---- factoring ----------------------------------------------------------------
def test_fallback_factors_small_modulus():
    k = weakrsa.generate(64)
    p, q = factoring.factor(k.n)
    assert p * q == k.n and {p, q} == {k.p, k.q}


def test_fallback_factors_close_prime_256bit_fast():
    """Close primes are Fermat-factorable even at 256 bits, no yafu needed."""
    k = weakrsa.generate(256, close=True)
    t = time.time()
    p, q = factoring.factor(k.n)
    assert p * q == k.n and time.time() - t < 5


# ---- end to end: MITM intercepts and decrypts --------------------------------
def _wait(pred, t=10.0):
    end = time.time() + t
    while time.time() < end and not pred():
        time.sleep(0.02)
    return pred()


def test_mitm_decrypts_weak_rsa_message(tmp_path):
    got = []
    rx = Node(None, None, "127.0.0.1", 0, tmp_path / "in3", on_message=lambda p, d: got.append(d),
              on_event=lambda e: None, mode=WEAK_RSA, weak_close=True)
    tx = Node(None, None, "127.0.0.1", 0, tmp_path / "in1", on_event=lambda e: None,
              mode=WEAK_RSA, weak_close=True)
    rx.start(); tx.start()
    m = MITM([Route("L1->L3", 0, "127.0.0.1", rx.port)], bind_host="127.0.0.1",
             capture_dir=tmp_path / "cap", on_event=lambda e: None)
    m.start()
    try:
        wav = make_test_wav(2)
        tx.send("127.0.0.1", m.routes[0].port, wav)
        assert _wait(lambda: got == [wav])            # receiver gets it
        info = m.decrypt_last_weak_session(lambda t: None)
        assert info["wav"] == wav                     # MITM recovers the exact voice
        assert info["p"] * info["q"] == info["n"]
        wrapped = m.last_weak_session().first(WEAK_WRAP)
        assert weakrsa.unwrap(wrapped, info["n"], info["d"]) == info["aes_key"]
    finally:
        m.stop(); rx.stop(); tx.stop()


def test_decrypt_without_capture_raises(tmp_path):
    m = MITM([Route("L1->L3", 0, "127.0.0.1", 9)], bind_host="127.0.0.1", capture_dir=tmp_path / "c")
    with pytest.raises(RuntimeError):
        m.decrypt_last_weak_session(lambda t: None)
