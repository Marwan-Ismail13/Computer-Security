"""Audio helpers.

Two shapes of audio travel through SecureVoice:

* a whole *message* - a mono 16-bit WAV file (16 kHz), sent in one MESSAGE frame;
* a live *call* - the microphone captured in small fixed PCM chunks, each sent in
  its own AUDIO frame and played the moment it arrives.

``MicStream`` and ``SpeakerStream`` wrap sounddevice for the call; they are imported
lazily so the protocol, the tests and the self test need no audio device.
"""
from __future__ import annotations

import io
import math
import queue
import struct
import threading
import wave

RATE = 16000

# A live call is streamed as fixed PCM chunks.  20 ms at 16 kHz mono 16-bit:
CHUNK_SAMPLES = 320                     # samples per chunk
CHUNK_SECONDS = CHUNK_SAMPLES / RATE    # 0.02 s -> 50 chunks/second
CHUNK_BYTES = CHUNK_SAMPLES * 2         # 16-bit mono


def pcm_to_wav(pcm: bytes, rate: int = RATE, channels: int = 1) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)
    return buf.getvalue()


def make_test_wav(seconds: float = 2.0, rate: int = RATE, freq: float = 440.0) -> bytes:
    """A sine tone: lets you test the whole system without a microphone."""
    n = int(seconds * rate)
    pcm = b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * freq * i / rate)))
                   for i in range(n))
    return pcm_to_wav(pcm, rate)


def record_wav(seconds: float, rate: int = RATE) -> bytes:
    import sounddevice as sd            # imported lazily so tests need no audio device
    audio = sd.rec(int(seconds * rate), samplerate=rate, channels=1, dtype="int16")
    sd.wait()
    return pcm_to_wav(audio.tobytes(), rate)


def play_wav(wav_bytes: bytes) -> None:
    import numpy as np
    import sounddevice as sd
    with wave.open(io.BytesIO(wav_bytes)) as w:
        rate, ch = w.getframerate(), w.getnchannels()
        data = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16)
    sd.play(data.reshape(-1, ch), rate)
    sd.wait()


def wav_duration(wav_bytes: bytes) -> float:
    with wave.open(io.BytesIO(wav_bytes)) as w:
        return w.getnframes() / w.getframerate()


# ============================================================ live call streams
class MicStream:
    """Microphone -> fixed PCM chunks, for a live call.

    Use it as the ``chunk_source`` of ``Node.stream_call``:  ``read()`` blocks for
    roughly one chunk (20 ms) and returns ``CHUNK_BYTES`` of PCM, or ``b""`` once
    ``stop()`` has been called and the buffer has drained (which ends the call).
    """

    def __init__(self, rate: int = RATE, chunk: int = CHUNK_SAMPLES):
        self.rate, self.chunk = rate, chunk
        self._q: "queue.Queue[bytes]" = queue.Queue(maxsize=200)
        self._stop = threading.Event()
        self._stream = None

    def start(self) -> "MicStream":
        import sounddevice as sd                 # lazy: no device needed to import
        self._stream = sd.InputStream(samplerate=self.rate, channels=1, dtype="int16",
                                      blocksize=self.chunk, callback=self._cb)
        self._stream.start()
        return self

    def _cb(self, indata, frames, time_info, status):   # runs on the audio thread
        if not self._stop.is_set():
            try:
                self._q.put_nowait(bytes(indata))
            except queue.Full:
                pass                                # drop a chunk rather than lag

    def read(self) -> bytes:
        if self._stop.is_set() and self._q.empty():
            return b""
        try:
            return self._q.get(timeout=0.2)
        except queue.Empty:
            return b"" if self._stop.is_set() else b"\x00" * CHUNK_BYTES

    def stop(self) -> None:
        self._stop.set()
        if self._stream is not None:
            try:
                self._stream.stop(); self._stream.close()
            except Exception:
                pass
            self._stream = None


class SpeakerStream:
    """Fixed PCM chunks -> speaker, for a live call.

    ``feed(pcm)`` is safe to call from the network thread; a sounddevice output
    callback pulls whatever has arrived and plays silence on underflow.
    """

    def __init__(self, rate: int = RATE, chunk: int = CHUNK_SAMPLES):
        self.rate, self.chunk = rate, chunk
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._stream = None

    def start(self) -> "SpeakerStream":
        import numpy as np
        import sounddevice as sd
        self._np = np
        self._stream = sd.OutputStream(samplerate=self.rate, channels=1, dtype="int16",
                                       blocksize=self.chunk, callback=self._cb)
        self._stream.start()
        return self

    def _cb(self, outdata, frames, time_info, status):
        want = frames * 2
        with self._lock:
            take = bytes(self._buf[:want])
            del self._buf[:want]
        if len(take) < want:
            take += b"\x00" * (want - len(take))            # underflow -> silence
        outdata[:] = self._np.frombuffer(take, dtype="int16").reshape(-1, 1)

    def feed(self, pcm: bytes) -> None:
        with self._lock:
            self._buf += pcm
            if len(self._buf) > self.rate * 2 * 2:          # cap backlog at ~2 s
                del self._buf[:len(self._buf) - self.rate * 2 * 2]

    def stop(self) -> None:
        if self._stream is not None:
            try:
                self._stream.stop(); self._stream.close()
            except Exception:
                pass
            self._stream = None
