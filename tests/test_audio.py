"""Audio conversion tests (no microphone or speaker needed)."""
import io
import wave

import numpy as np
import pytest

from securevoice.audio import (make_test_wav, normalize_audio, wav_duration,
                               wav_to_float32)


def make_wav(width, rate, channels, frames):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels); w.setsampwidth(width); w.setframerate(rate)
        w.writeframes(frames)
    return buf.getvalue()


def test_8bit_unsigned_wav_is_read_correctly():
    # 8-bit WAV is unsigned: 128 = silence, 255 = max, 0 = min  (this was the "corrupted sound" bug)
    data, rate = wav_to_float32(make_wav(1, 11025, 1, bytes([128, 255, 0])))
    assert rate == 11025 and data.shape == (3, 1)
    assert data[0, 0] == 0.0 and data[1, 0] > 0.99 and data[2, 0] == -1.0


def test_16bit_stereo_shape():
    frames = np.array([0, 16384, -16384, 32767], dtype=np.int16).tobytes()
    data, _ = wav_to_float32(make_wav(2, 44100, 2, frames))
    assert data.shape == (2, 2) and abs(data[0, 1] - 0.5) < 1e-4


def test_24bit_negative_sample():
    data, _ = wav_to_float32(make_wav(3, 16000, 1, bytes([0x00, 0x00, 0x80])))   # -8388608
    assert data[0, 0] == -1.0


def test_normalize_converts_any_wav_to_mono_16bit_16k():
    pytest.importorskip("miniaudio")
    src = make_wav(1, 11025, 1, bytes([128, 200] * 5512))            # 8-bit 11.025 kHz, 1 s
    out = normalize_audio(src)
    with wave.open(io.BytesIO(out)) as w:
        assert (w.getnchannels(), w.getsampwidth(), w.getframerate()) == (1, 2, 16000)
    assert 0.95 < wav_duration(out) < 1.05


def test_normalize_decodes_mp3():
    miniaudio = pytest.importorskip("miniaudio")
    lameenc = pytest.importorskip("lameenc")
    wav = make_test_wav(1.0, rate=16000)
    with wave.open(io.BytesIO(wav)) as w:
        pcm = w.readframes(w.getnframes())
    enc = lameenc.Encoder()
    enc.set_bit_rate(64); enc.set_in_sample_rate(16000); enc.set_channels(1); enc.set_quality(7)
    mp3 = enc.encode(pcm) + enc.flush()
    out = normalize_audio(mp3)
    assert 0.9 < wav_duration(out) < 1.2


def test_garbage_file_gives_clear_error():
    pytest.importorskip("miniaudio")
    with pytest.raises(ValueError):
        normalize_audio(b"this is not audio at all")
