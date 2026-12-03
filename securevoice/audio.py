"""Audio helpers.  Messages travel as mono 16-bit 16 kHz WAV files.

Any file the user picks (MP3, WAV of any bit depth / sample rate / channels, FLAC,
OGG) is converted to that format *before* sending, so every receiver can play it.
"""
from __future__ import annotations

import io
import math
import struct
import wave
from pathlib import Path

RATE = 16000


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


# ------------------------------------------------------------ file -> message
def normalize_audio(data: bytes, rate: int = RATE) -> bytes:
    """Decode MP3/WAV/FLAC/OGG bytes and return mono 16-bit `rate` Hz WAV bytes."""
    try:
        import miniaudio
    except ImportError as exc:
        raise RuntimeError("MP3 support needs:  python -m pip install miniaudio") from exc
    try:
        decoded = miniaudio.decode(bytes(data), output_format=miniaudio.SampleFormat.SIGNED16,
                                   nchannels=1, sample_rate=rate)
    except miniaudio.DecodeError as exc:
        raise ValueError(f"unsupported or corrupted audio file: {exc}") from exc
    return pcm_to_wav(decoded.samples.tobytes(), rate)


def load_audio(path: str | Path) -> bytes:
    """Read an audio file of (almost) any type and return a ready-to-send WAV."""
    return normalize_audio(Path(path).read_bytes())


# ------------------------------------------------------------------ playback
def wav_to_float32(wav_bytes: bytes):
    """WAV bytes (8/16/24/32-bit PCM) -> (float32 array shape (n, channels), rate)."""
    import numpy as np
    with wave.open(io.BytesIO(wav_bytes)) as w:
        rate, ch, width = w.getframerate(), w.getnchannels(), w.getsampwidth()
        raw = w.readframes(w.getnframes())
    if width == 1:                                   # 8-bit WAV is UNSIGNED
        a = (np.frombuffer(raw, np.uint8).astype(np.float32) - 128.0) / 128.0
    elif width == 2:
        a = np.frombuffer(raw, np.int16).astype(np.float32) / 32768.0
    elif width == 3:
        b = np.frombuffer(raw, np.uint8).reshape(-1, 3).astype(np.int32)
        v = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
        a = ((v ^ 0x800000) - 0x800000).astype(np.float32) / 8388608.0
    elif width == 4:
        a = np.frombuffer(raw, np.int32).astype(np.float32) / 2147483648.0
    else:
        raise ValueError(f"unsupported sample width: {width} bytes")
    return a.reshape(-1, ch), rate


def play_wav(wav_bytes: bytes) -> None:
    import sounddevice as sd
    try:
        data, rate = wav_to_float32(wav_bytes)
    except (wave.Error, ValueError, EOFError):       # float WAV, odd header ... convert first
        data, rate = wav_to_float32(normalize_audio(wav_bytes))
    sd.play(data, rate)
    sd.wait()


def wav_duration(wav_bytes: bytes) -> float:
    with wave.open(io.BytesIO(wav_bytes)) as w:
        return w.getnframes() / w.getframerate()


# ----------------------------------------------------------------- recording
class Recorder:
    """Record from the microphone until stop() is called (any length)."""

    def __init__(self, rate: int = RATE):
        self.rate = rate
        self._chunks: list = []
        self._stream = None

    def start(self) -> None:
        import sounddevice as sd
        self._chunks = []
        self._stream = sd.InputStream(samplerate=self.rate, channels=1, dtype="int16",
                                      callback=self._callback)
        self._stream.start()

    def _callback(self, indata, frames, time_info, status) -> None:
        self._chunks.append(indata.copy())

    def seconds(self) -> float:
        return sum(len(c) for c in self._chunks) / self.rate

    def stop(self) -> bytes:
        """Stop recording and return the message as WAV bytes (empty WAV if nothing heard)."""
        import numpy as np
        if self._stream is not None:
            self._stream.stop()
            self._stream.close()
            self._stream = None
        pcm = np.concatenate(self._chunks).tobytes() if self._chunks else b""
        return pcm_to_wav(pcm, self.rate)


def record_wav(seconds: float, rate: int = RATE) -> bytes:
    """Fixed-length recording."""
    import sounddevice as sd
    audio = sd.rec(int(seconds * rate), samplerate=rate, channels=1, dtype="int16")
    sd.wait()
    return pcm_to_wav(audio.tobytes(), rate)
