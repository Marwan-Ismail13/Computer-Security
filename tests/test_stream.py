"""Integration tests for the real-time call: streamed AUDIO frames over real
TCP sockets, in every mode, plus the MITM capturing and reassembling a call."""
import time

import pytest

from securevoice.audio import CHUNK_BYTES, pcm_to_wav
from securevoice.crypto_layers import generate_rsa_keypair
from securevoice.mitm import MITM, Route
from securevoice.node import AES_ONLY, FULL, WEAK_RSA, Node


def wait_for(pred, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


def chunks(n, start=0):
    return [bytes([(start + i) % 256]) * CHUNK_BYTES for i in range(n)]


def source_of(items):
    it = iter(items)
    return lambda: next(it, b"")


# ---- the call delivers in every mode --------------------------------------
def test_call_full_mode(tmp_path):
    a, b = generate_rsa_keypair(), generate_rsa_keypair()
    heard = []
    rx = Node(b, a.public_key(), "127.0.0.1", 0, tmp_path / "r", on_audio=heard.append,
              on_event=lambda e: None, mode=FULL)
    tx = Node(a, b.public_key(), "127.0.0.1", 0, tmp_path / "s", on_event=lambda e: None, mode=FULL)
    rx.start(); tx.start()
    try:
        data = chunks(30)
        sent = tx.stream_call("127.0.0.1", rx.port, source_of(data))
        assert sent == 30
        assert wait_for(lambda: heard == data)
    finally:
        rx.stop(); tx.stop()


def test_call_aes_only_mode(tmp_path):
    heard = []
    rx = Node(None, None, "127.0.0.1", 0, tmp_path / "r", on_audio=heard.append,
              on_event=lambda e: None, mode=AES_ONLY, passphrase="pw")
    tx = Node(None, None, "127.0.0.1", 0, tmp_path / "s", on_event=lambda e: None,
              mode=AES_ONLY, passphrase="pw")
    rx.start(); tx.start()
    try:
        data = chunks(20, start=7)
        tx.stream_call("127.0.0.1", rx.port, source_of(data))
        assert wait_for(lambda: heard == data)
    finally:
        rx.stop(); tx.stop()


def test_call_weak_rsa_mode(tmp_path):
    heard = []
    rx = Node(None, None, "127.0.0.1", 0, tmp_path / "r", on_audio=heard.append,
              on_event=lambda e: None, mode=WEAK_RSA, weak_close=True)
    tx = Node(None, None, "127.0.0.1", 0, tmp_path / "s", on_event=lambda e: None,
              mode=WEAK_RSA, weak_close=True)
    rx.start(); tx.start()
    try:
        data = chunks(15)
        tx.stream_call("127.0.0.1", rx.port, source_of(data))
        assert wait_for(lambda: heard == data)
    finally:
        rx.stop(); tx.stop()


# ---- the MITM relays and then breaks the captured call --------------------
def test_mitm_relays_and_decrypts_call(tmp_path):
    heard = []
    rx = Node(None, None, "127.0.0.1", 0, tmp_path / "r", on_audio=heard.append,
              on_event=lambda e: None, mode=WEAK_RSA, weak_close=True)
    tx = Node(None, None, "127.0.0.1", 0, tmp_path / "s", on_event=lambda e: None,
              mode=WEAK_RSA, weak_close=True)
    rx.start(); tx.start()
    m = MITM([Route("L1->L3", 0, "127.0.0.1", rx.port)], bind_host="127.0.0.1",
             capture_dir=tmp_path / "cap", on_event=lambda e: None)
    m.start()
    try:
        data = chunks(40)
        tx.stream_call("127.0.0.1", m.routes[0].port, source_of(data))
        assert wait_for(lambda: heard == data)               # still delivered through the MITM
        assert m.captured_chunks >= 40
        info = m.decrypt_last_weak_session(lambda t: None)
        assert info["chunks"] == 40
        assert info["p"] * info["q"] == info["n"]
        assert info["wav"] == pcm_to_wav(b"".join(data))     # exact voice recovered
    finally:
        m.stop(); rx.stop(); tx.stop()


def test_mitm_drop_silences_the_call(tmp_path):
    heard = []
    rx = Node(None, None, "127.0.0.1", 0, tmp_path / "r", on_audio=heard.append,
              on_event=lambda e: None, mode=WEAK_RSA, weak_close=True)
    tx = Node(None, None, "127.0.0.1", 0, tmp_path / "s", on_event=lambda e: None,
              mode=WEAK_RSA, weak_close=True)
    rx.start(); tx.start()
    m = MITM([Route("L1->L3", 0, "127.0.0.1", rx.port)], bind_host="127.0.0.1",
             capture_dir=tmp_path / "cap", on_event=lambda e: None, mode="drop")
    m.start()
    try:
        tx.stream_call("127.0.0.1", m.routes[0].port, source_of(chunks(20)))
        time.sleep(0.5)
        assert heard == []                                   # dropped: nothing reaches the receiver
        assert m.captured_chunks >= 20                       # but the MITM still captured it
    finally:
        m.stop(); rx.stop(); tx.stop()
