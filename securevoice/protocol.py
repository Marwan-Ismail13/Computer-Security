"""Tiny length-prefixed framing for TCP:  | type 1B | length 4B | payload |

Frame types of one secure session (receiver = server, sender = client):

    server -> client   CHALLENGE   16 random bytes (fresh per connection)
    client -> server   HANDSHAKE   RSA-wrapped session keys + signature (see crypto_layers)
    client -> server   MESSAGE     one encrypted packet (a whole .wav; repeatable)
    client -> server   AUDIO       one encrypted PCM chunk of a live call (streamed)

The first client->server frame tells the receiver which security mode is in use:
a HANDSHAKE frame means the full 3-layer mode; an AES_HELLO frame (carrying the
PBKDF2 salt) means the single-layer AES-only mode.  In AES-only mode the MESSAGE
and AUDIO frames carry no HMAC tag (see crypto_layers.AesOnlySender).

A real-time call is just a long run of AUDIO frames after the handshake: the
sender captures the microphone in small chunks, encrypts each one and streams it;
the receiver decrypts and plays each chunk as it arrives.  The call ends when the
sender closes the connection.
"""
from __future__ import annotations

import socket
import struct

CHALLENGE = 1
HANDSHAKE = 2
MESSAGE = 3
AES_HELLO = 4          # single-layer AES mode: payload = PBKDF2 salt (16 bytes)
WEAK_HELLO = 5         # weak-RSA mode: receiver -> sender, payload = serialized weak public key (n, e)
WEAK_WRAP = 6          # weak-RSA mode: sender -> receiver, payload = AES-128 key wrapped with (n, e)
AUDIO = 7              # live call: one encrypted PCM chunk (same crypto as MESSAGE, streamed)

HEADER = struct.Struct(">BI")
MAX_FRAME = 64 * 1024 * 1024          # 64 MB: far above 1 minute of WAV audio


class ProtocolError(Exception):
    """Malformed or unexpected data on the wire."""


class ConnectionClosed(Exception):
    """Peer closed the connection cleanly between two frames."""


def recv_exact(sock: socket.socket, n: int, at_boundary: bool = False) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            if at_boundary and not buf:
                raise ConnectionClosed()
            raise ProtocolError("connection closed in the middle of a frame")
        buf += chunk
    return bytes(buf)


def write_frame(sock: socket.socket, ftype: int, payload: bytes) -> None:
    sock.sendall(HEADER.pack(ftype, len(payload)) + payload)


def read_frame(sock: socket.socket) -> tuple[int, bytes]:
    ftype, length = HEADER.unpack(recv_exact(sock, HEADER.size, at_boundary=True))
    if length > MAX_FRAME:
        raise ProtocolError(f"frame too large ({length} bytes)")
    return ftype, recv_exact(sock, length)
