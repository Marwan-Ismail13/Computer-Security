# SecureVoice — Test Report

**Project:** SecureVoice (Computer Security course project)
**Scope of this run:** real-time encrypted voice call, weak RSA‑256 + AES‑128,
MITM auto‑IP discovery, and MITM call interception/decryption.
**Date:** 2026‑12‑04
**Environment:** Python 3.13, Linux, `pytest` + built‑in self test.
**How to reproduce:**

```bash
pip install -r requirements.txt
python -m pytest -q            # unit + integration suite
python -m securevoice.selftest # end-to-end self test
```

## Summary

| Suite | Tests | Passed | Failed |
|-------|------:|-------:|-------:|
| Unit + integration (`pytest`) | 68 | **68** | 0 |
| End‑to‑end self test (`selftest`) | 17 checks | **17** | 0 |
| **Total** | **85** | **85** | **0** |

Result: **ALL PASSED.**

## Unit & integration tests (`pytest`) — 68 passed

| File | Tests | Result | What it covers |
|------|------:|:------:|----------------|
| `tests/test_crypto_layers.py` | 18 | PASS | RSA‑2048 handshake (OAEP + PSS), AES‑256‑CBC, HMAC‑SHA256, encrypt‑then‑MAC, sequence numbers, padding, tamper/replay rejection. |
| `tests/test_cryptanalysis.py` | 9 | PASS | Passive analysis: entropy, chi‑square, repeated‑block detection, brute‑force rate, ciphertext‑as‑audio. |
| `tests/test_weakrsa.py` | 8 | PASS | Hand‑written weak RSA‑256 keygen, PKCS#1 v1.5 wrap/unwrap, public‑key serialization, factoring (small and close‑prime keys), end‑to‑end key recovery. |
| `tests/test_mitm.py` | 11 | PASS | Relay in both directions; active attacks (tamper, replay, inject, keyswap, drop); session capture; weak‑RSA decryption. |
| `tests/test_network.py` | 9 | PASS | Two nodes over real TCP sockets; one‑shot message delivery both directions; 60 s message; inbox persistence; network‑level attack handling. |
| `tests/test_aes_only.py` | 8 | PASS | Single‑layer AES‑only mode: delivery works, but tampering is **not** detected (the intended weakness). |
| **`tests/test_stream.py` (new)** | **5** | **PASS** | **Real‑time call:** streamed `AUDIO` frames in full / AES‑only / weak‑RSA modes; MITM relays *and* reassembles the whole captured call; `drop` mode silences the call while the MITM still captures it. |

### New streaming test cases (`tests/test_stream.py`)

1. `test_call_full_mode` — a 30‑chunk call over the 3‑layer mode delivers every chunk in order.
2. `test_call_aes_only_mode` — same for single‑layer AES‑only mode.
3. `test_call_weak_rsa_mode` — same for the weak RSA‑256 + AES‑128 mode.
4. `test_mitm_relays_and_decrypts_call` — the MITM forwards a 40‑chunk call (receiver still hears it), factors the weak modulus, and reconstructs a `.wav` **byte‑identical** to the original audio (`p·q = n` verified).
5. `test_mitm_drop_silences_the_call` — in `drop` mode the receiver hears nothing, yet the MITM still captured ≥ 40 chunks for offline analysis.

## End‑to‑end self test (`python -m securevoice.selftest`) — 17/17 passed

Runs Laptop 1 → MITM → Laptop 3 on localhost with real sockets and real keys:

| # | Check | Result |
|---|-------|:------:|
| 1 | 60 s voice message L1 → MITM → L3 | PASS |
| 2 | Reply L3 → MITM → L1 | PASS |
| 3 | Passive analysis: ciphertext looks random (entropy 7.9999) | PASS |
| 4 | Active attack `tamper` blocked (IntegrityError) | PASS |
| 5 | Active attack `replay` blocked (ReplayError) | PASS |
| 6 | Active attack `inject` blocked (IntegrityError) | PASS |
| 7 | Active attack `keyswap` blocked (HandshakeError) | PASS |
| 8 | Whole‑session replay blocked | PASS |
| 9 | Brute force fails (~200k keys/s → infeasible for AES‑256) | PASS |
| 10 | AES‑only mode delivers the message | PASS |
| 11 | AES‑only: tampering is NOT detected (expected weakness) | PASS |
| 12 | Weak‑RSA mode delivers the message | PASS |
| 13 | MITM factors the weak key and decrypts the voice (255‑bit modulus, ~0.01 s) | PASS |
| 14 | **Live call: receiver plays every streamed chunk (25 chunks)** | PASS |
| 15 | **MITM reassembles the whole call from captured chunks (0.50 s rebuilt)** | PASS |
| 16 | **Auto IP discovery runs without error** | PASS |
| 17 | Audio library loads | PASS |

## Notes & known limitations

- **Audio hardware:** the suite runs headless. `sounddevice` is imported lazily, so
  no microphone or speaker is needed for the tests; live capture/playback is exercised
  on a real device at demo time.
- **Factoring in tests:** test and self‑test keys use deliberately *close* primes so the
  built‑in Fermat step recovers them instantly without the external `yafu` binary. On the
  live demo the modulus is a normal weak 256‑bit key factored by `yafu` (with the Python
  Pollard‑rho/Fermat fallback if `yafu` is absent).
- **Auto IP discovery:** on a development machine no LAN peers are found (0 peers), which is
  expected; the check only verifies the scan runs and returns a well‑formed result. On the
  phone hotspot it returns the other two laptops.
- **GUI:** not render‑tested in this headless CI environment (no Tk display); it is
  byte‑compiled and all of its call/MITM logic is covered by the tests above. The packaged
  app is self‑tested on Windows, macOS and Linux by the release workflow.
