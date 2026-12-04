"""A SecureVoice node = listener (receives) + sender (connects out).

Full duplex is achieved by giving every laptop BOTH roles: it listens on its own
port for incoming messages and opens a connection to the peer to send.  Each
direction therefore has its own handshake and its own session keys.
"""
from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path
from typing import Callable

from . import weakrsa
from .crypto_layers import (SALT_LEN, AesOnlyReceiver, AesOnlySender, CryptoError,
                            IntegrityError, ReplayError, SecureReceiver,
                            SecureSender, accept_handshake, create_handshake,
                            derive_key_from_passphrase)
from .protocol import (AES_HELLO, AUDIO, CHALLENGE, HANDSHAKE, MESSAGE, WEAK_HELLO,
                       WEAK_WRAP, ConnectionClosed, ProtocolError, read_frame,
                       write_frame)

CHALLENGE_LEN = 16

FULL = "full"          # three layers: RSA + AES + HMAC
AES_ONLY = "aes"       # single layer: AES-256-CBC with a passphrase-derived key
WEAK_RSA = "weakrsa"   # proof of concept: weak RSA-256 wraps an AES-128 key (breakable by the MITM)


class Node:
    def __init__(self, my_private, peer_public, listen_host: str = "0.0.0.0",
                 listen_port: int = 12347, inbox: str | Path = "inbox",
                 on_message: Callable[[Path, bytes], None] | None = None,
                 on_event: Callable[[str], None] | None = None,
                 on_audio: Callable[[bytes], None] | None = None,
                 mode: str = FULL, passphrase: str = "", weak_bits: int = 256,
                 weak_close: bool = False):
        self._private = my_private
        self._peer_public = peer_public
        self.mode = mode                 # FULL, AES_ONLY or WEAK_RSA; chosen in the GUI
        self.passphrase = passphrase     # used only in AES_ONLY mode
        self.weak_bits = weak_bits       # modulus size for WEAK_RSA mode
        self.weak_close = weak_close     # close primes = Fermat-factorable without yafu (tests)
        self._host, self._port_req = listen_host, listen_port
        self._inbox = Path(inbox)
        self._on_message = on_message or (lambda path, data: None)
        self._on_event = on_event or (lambda text: print(text, flush=True))
        # called with each decrypted PCM chunk of an incoming live call:
        self._on_audio = on_audio or (lambda pcm: None)
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._counter = 0
        self._lock = threading.Lock()
        self.port = listen_port

    # ------------------------------------------------------------ receiving
    def start(self) -> None:
        self._inbox.mkdir(parents=True, exist_ok=True)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":                      # on Windows REUSEADDR would allow port hijacking
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self._host, self._port_req))
        s.listen(5)
        s.settimeout(0.5)
        self._sock = s
        self.port = s.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        self._on_event(f"listening on {self._host}:{self.port}")

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn: socket.socket, addr) -> None:
        who = f"{addr[0]}:{addr[1]}"
        with conn:
            conn.settimeout(60)
            try:
                if self.mode == WEAK_RSA:                     # weak RSA-256 proof of concept
                    wk = weakrsa.generate(self.weak_bits, close=self.weak_close)
                    write_frame(conn, WEAK_HELLO, weakrsa.serialize_public(wk.n, wk.e))
                    ftype, wrapped = read_frame(conn)
                    if ftype != WEAK_WRAP:
                        raise ProtocolError("expected WEAK_WRAP frame")
                    aes_key = weakrsa.unwrap(wrapped, wk.n, wk.d)
                    receiver = AesOnlyReceiver(aes_key)
                    self._on_event(f"weak-RSA session with {who} ({wk.bits}-bit modulus wrapping "
                                   "an AES-128 key, no integrity - breakable)")
                else:
                    challenge = os.urandom(CHALLENGE_LEN)
                    write_frame(conn, CHALLENGE, challenge)
                    ftype, first = read_frame(conn)
                    if ftype == HANDSHAKE:                    # full 3-layer mode
                        keys = accept_handshake(first, self._private, self._peer_public, challenge)
                        receiver = SecureReceiver(keys)
                        self._on_event(f"handshake OK with {who} (3-layer mode)")
                    elif ftype == AES_HELLO:                  # single-layer AES-only mode
                        if len(first) != SALT_LEN:
                            raise ProtocolError("bad AES_HELLO salt length")
                        key = derive_key_from_passphrase(self.passphrase, first)
                        receiver = AesOnlyReceiver(key)
                        self._on_event(f"AES-only session with {who} (1-layer mode, no integrity check)")
                    else:
                        raise ProtocolError("expected HANDSHAKE or AES_HELLO frame")
                in_call, chunks = False, 0
                while True:
                    try:
                        ftype, payload = read_frame(conn)
                    except ConnectionClosed:
                        break
                    if ftype == AUDIO:                             # live call: one PCM chunk
                        if not in_call:
                            in_call = True
                            self._on_event(f"call started from {who}")
                        try:
                            pcm = receiver.decrypt(payload)
                        except (IntegrityError, ReplayError) as exc:
                            self._on_event(f"REJECTED audio chunk from {who}: "
                                           f"{type(exc).__name__}: {exc}")
                            continue
                        chunks += 1
                        self._on_audio(pcm)
                        continue
                    if ftype != MESSAGE:
                        raise ProtocolError("expected MESSAGE or AUDIO frame")
                    try:
                        data = receiver.decrypt(payload)
                    except (IntegrityError, ReplayError) as exc:   # drop packet, keep session
                        self._on_event(f"REJECTED packet from {who}: "
                                       f"{type(exc).__name__}: {exc}")
                        continue
                    path = self._save(data)
                    self._on_event(f"received {len(data)} bytes from {who} -> {path}")
                    self._on_message(path, data)
                if in_call:
                    secs = chunks * 0.02
                    self._on_event(f"call ended from {who} ({chunks} chunks, ~{secs:.0f} s of audio)")
            except CryptoError as exc:
                self._on_event(f"REJECTED handshake from {who}: {type(exc).__name__}: {exc}")
            except (ProtocolError, OSError) as exc:
                self._on_event(f"connection problem with {who}: {exc}")

    def _save(self, data: bytes) -> Path:
        with self._lock:
            self._counter += 1
            name = f"msg_{time.strftime('%Y%m%d_%H%M%S')}_{self._counter}.wav"
        path = self._inbox / name
        path.write_bytes(data)
        return path

    # -------------------------------------------------------------- sending
    def _client_handshake(self, s: socket.socket):
        """Run the right handshake for this node's mode; return an encryptor
        (AesOnlySender or SecureSender) ready to encrypt MESSAGE/AUDIO frames."""
        ftype, first = read_frame(s)
        if ftype == WEAK_HELLO:                               # weak RSA-256 proof of concept
            n, e = weakrsa.deserialize_public(first)
            aes_key = os.urandom(weakrsa.AES128_KEY_LEN)
            write_frame(s, WEAK_WRAP, weakrsa.wrap(aes_key, n, e))
            return AesOnlySender(aes_key)
        if ftype != CHALLENGE:
            raise ProtocolError("expected CHALLENGE or WEAK_HELLO frame")
        if self.mode == AES_ONLY:                             # single layer: AES only
            salt = os.urandom(SALT_LEN)
            key = derive_key_from_passphrase(self.passphrase, salt)
            write_frame(s, AES_HELLO, salt)
            return AesOnlySender(key)
        keys, hs = create_handshake(self._private, self._peer_public, first)  # full 3 layers
        write_frame(s, HANDSHAKE, hs)
        return SecureSender(keys)

    def send(self, host: str, port: int, data: bytes, timeout: float = 15.0) -> None:
        """Connect, run the handshake, send one encrypted message (a whole .wav)."""
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(60)
            sender = self._client_handshake(s)
            write_frame(s, MESSAGE, sender.encrypt(data))

    def stream_call(self, host: str, port: int,
                    chunk_source: Callable[[], bytes],
                    stop_event: "threading.Event | None" = None,
                    on_stat: Callable[[int, int], None] | None = None,
                    timeout: float = 15.0) -> int:
        """Place a live call: handshake once, then stream encrypted PCM chunks.

        ``chunk_source()`` is called repeatedly; it returns the next PCM chunk
        (blocking for roughly one chunk's worth of time) or ``b""`` to hang up.
        Each chunk is encrypted and sent as its own AUDIO frame.  Returns the
        number of chunks sent.  Used by the GUI (microphone) and the tests.
        """
        stop_event = stop_event or threading.Event()
        sent = 0
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(60)
            sender = self._client_handshake(s)
            self._on_event(f"call connected to {host}:{port}")
            while not stop_event.is_set():
                pcm = chunk_source()
                if not pcm:
                    break
                write_frame(s, AUDIO, sender.encrypt(pcm))
                sent += 1
                if on_stat:
                    on_stat(sent, len(pcm))
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        self._on_event(f"call ended ({sent} chunks sent)")
        return sent
