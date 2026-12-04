# SecureVoice - Layered Cryptography for a Live Voice Call

**Course:** CS 401 Computer Security - MSA University, Fall 2026
**Team (2 students):** Marwan Ismail, _<partner name>_

> **Current build - real-time call + "break the cipher" proof of concept.** Laptop 1 and Laptop 3 hold a
> **live voice call**: the microphone is captured in small chunks, each chunk encrypted and streamed. Every
> chunk is protected with **AES-128**, whose key is wrapped with a **deliberately weak 256-bit RSA** key
> (no HMAC, no signature). The MITM laptop **auto-detects the two laptops on the phone hotspot**, relays and
> captures the stream, then **factors the RSA key with yafu and reassembles the whole intercepted call**
> (see *Weak RSA mode* below and `docs/LIVE_RUN_GUIDE.md`). The original **three-layer** design described
> next remains in the code as a library (`crypto_layers.py`) and its tests.

## What is this project?

A Python system in which two laptops hold a **real-time encrypted voice call** over a network, and a third
**Man-in-the-Middle (MITM)** laptop **attacks its own system** to show what the encryption stops and why.
Audio streams as a run of small encrypted chunks (TCP), decrypted and played the moment each arrives.

```
 Laptop 1 (Source)              Laptop 2 (MITM)               Laptop 3 (Destination)
 capture mic in chunks          auto-detect peers on hotspot  receive chunks
 weak-RSA key wrap  --------->  relay + capture the stream -> unwrap AES key
 AES-128-CBC per chunk          (then factor the key and      AES-128-CBC decrypt
 stream the call                 reassemble the whole call)   play in near real time
        <------------------ works in both directions ------------------>
```

## The three layers

| Layer | Algorithm | Job | Stops |
|------:|-----------|-----|-------|
| 1 | **RSA-2048** (OAEP encryption + PSS signature) | Deliver the session keys and authenticate the sender | Key theft, fake-key MITM |
| 2 | **AES-256-CBC** (random IV per packet) | Encrypt the voice data | Eavesdropping (passive attack) |
| 3 | **HMAC-SHA256** + sequence number (encrypt-then-MAC) | Detect any change, reorder or replay | Tampering, injection, replay (active attack) |

Packet format: `| seq 8B | IV 16B | ciphertext | HMAC tag 32B |`. The HMAC is verified **before** anything is decrypted.
Each direction uses its own session keys, so a packet cannot be reflected back at its sender.

## Repository layout

```
securevoice/
  crypto_layers.py   the 3 layers (library): RSA handshake, AES-256-CBC, HMAC-SHA256
  weakrsa.py         weak RSA-256 proof of concept (textbook RSA + PKCS#1 v1.5, AES-128 wrap)
  factor.py          MITM factoring: yafu if present, else a small built-in fallback
  protocol.py        length-prefixed TCP frames
  node.py            listener + sender, full duplex; live-call streaming (stream_call)
  audio.py           record / play / test-tone WAV; MicStream + SpeakerStream for the live call
  keygen.py          RSA key pair per laptop
  cli.py             command-line app for Laptop 1 / Laptop 3
  gui.py             desktop app (CustomTkinter): role picker, endpoint and MITM views
  selftest.py        built-in end-to-end check (SecureVoice --selftest)
  paths.py           where keys / inbox / captures are stored
  icons.py           app icons drawn with Pillow
packaging/           PyInstaller spec, icon, build_windows.bat, build.sh
.github/workflows/   builds the Windows / macOS / Linux executables
  mitm.py            Laptop 2: auto IP discovery + relay + passive and active attacks
  cryptanalysis.py   entropy, chi-square, pattern, brute-force, traffic analysis
  demo_local.py      one-machine demo of the layers and 3 attacks
tests/               68 pytest cases (unit + integration incl. 3-node MITM and the live call)
docs/
  LIVE_RUN_GUIDE.md             step-by-step guide for the 3-laptop demo
  TEST_REPORT.md                passed/failed summary of the unit + integration tests
  SecureVoice_IEEE_Paper.docx   paper (IEEE conference format)
  SecureVoice_Presentation.pptx 10-slide presentation
  experiments.py                reproduces docs/results.json and the charts
  figures/                      charts, diagrams, GUI screenshots, demo GIF
keys/                RSA keys (private keys are git-ignored)
```

## Download and run (no Python needed)

SecureVoice ships as **one executable file** with Python and every library inside it.

1. Open the repository's **Releases** page (or the latest run under **Actions → build-executables
   → Artifacts**) and download `SecureVoice-Windows.zip` (or `-macOS.zip` / `-Linux.tar.gz`).
2. Unzip and double-click **SecureVoice.exe**. Windows SmartScreen may say *"Windows protected your PC"*
   because the file is not code-signed: click **More info → Run anyway**. On macOS: right-click → **Open**.
3. Choose **Voice endpoint** (Laptop 1 / 3) or **Man in the middle** (Laptop 2).
   **Run self-test** on the start screen checks the whole system on that laptop in ~15 seconds.

Keys, received messages and captures are stored in a `SecureVoice` folder in your home folder
(for example `C:\Users\<you>\SecureVoice`). The **Data folder** button opens it.

### Building the executable

GitHub builds it automatically: every push to `main` runs `.github/workflows/build.yml` on Windows,
macOS and Linux, runs the tests, builds with PyInstaller, runs the built app's `--selftest`, and
uploads the result. Pushing a tag (`git tag v1.0 && git push origin v1.0`) also attaches the files
to a GitHub Release.

To build by hand: `packaging\build_windows.bat` on Windows, `packaging/build.sh` on macOS/Linux
(only the person building needs Python). PyInstaller can only build for the OS it runs on.

## Quick start (from source)

```bash
git clone https://github.com/Marwan-Ismail13/Computer-Security
cd Computer-Security
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -q                  # 68 tests
python -m securevoice.demo_local     # see encryption + attacks being blocked
python -m securevoice.gui            # desktop app (role picker)
python -m securevoice.gui --mitm     # straight to the attacker view (Laptop 2)
python -m securevoice.selftest       # 3-node self-test incl. the live call and every attack
```

## Running on the 3 laptops

Full walkthrough for each of the three people: **[docs/LIVE_RUN_GUIDE.md](docs/LIVE_RUN_GUIDE.md)**.

In short: nothing to set up on the endpoints (no keys, no passphrase). On the **phone hotspot** (three
devices only), Laptop 2 clicks **Detect laptops on hotspot** — the MITM finds the other two by ARP and fills
in their IPs automatically (you can still type them). Both endpoints send to `<Laptop 2 IP>` (`:12347` from
Laptop 1, `:12348` from Laptop 3); the MITM forwards each one to the other. Laptop 1 presses **Start call**
and the live voice streams through Laptop 2; **Decrypt call** then factors the weak RSA key and reassembles
the whole intercepted call. Put **yafu** next to `SecureVoice.exe` on Laptop 2 for a real 256-bit key.

### Weak RSA mode (what the running app does)

The call uses the breakable scheme — there are **no keys to set up and no passphrase**:

1. The receiver generates a fresh **256-bit RSA** keypair and sends the public `(n, e)` on the wire.
2. The sender wraps a random **AES-128** key with `(n, e)` (PKCS#1 v1.5), then streams the microphone as a
   run of **AES-128-CBC** chunks (no HMAC, no signature), each in its own `AUDIO` frame.
3. The **MITM** captures `(n, e)`, the wrapped key and every audio chunk, **factors `n` with yafu** to get
   the private key, unwraps the AES key, and **decrypts and stitches the chunks back into the whole call**.

Laptop 2 needs the **yafu** binary next to `SecureVoice.exe` (or on PATH) to factor a real 256-bit key; a
small built-in factorer covers tiny keys (used by the self-test). From the CLI: endpoints default to
`--mode weakrsa` (type `call` to start the live call); on the MITM, `python -m securevoice.mitm --auto`
(or `--laptop1 <IP> --laptop3 <IP>`) then type `decrypt`.

## MITM actions

| Action | Kind | What happens |
|---|---|---|
| **Detect laptops** | setup | ARP-scan the hotspot and auto-fill the two laptops' IPs (no typing) |
| **Decrypt call** | break | factor the weak 256-bit modulus (yafu) → recover the AES-128 key → **reassemble and play the whole intercepted call** |
| Analyze traffic | passive | entropy, chi-square, repeated blocks, size leak, ciphertext played as audio — plain eavesdropping reads nothing |
| Brute force | passive | known-plaintext AES key search (shows AES itself is not the weak point) |
| tamper / inject / replay | active | with no HMAC these are accepted undetected (another consequence of the weak design) |
| drop | active | call silenced (denial of service) — the MITM still captures it |

The three-layer library (`crypto_layers.py`) still provides the full RSA-2048 + AES-256 + HMAC design and
its attacks (handshake, tamper-rejected, replay-rejected, key-swap-rejected); the tests exercise it, and the
earlier IEEE paper and slides describe it.

## Roadmap

- [x] Choose algorithms, project structure, README
- [x] Crypto layers (RSA handshake, AES-CBC, HMAC-SHA256, replay protection)
- [x] TCP networking with framing, both directions, replay-proof handshake
- [x] Audio record / play (`sounddevice`) and command-line app
- [x] Real-time streamed voice call (mic chunks → encrypt → stream → decrypt → play)
- [x] Related articles (references in the paper)
- [x] GUI (CustomTkinter, light/dark) for endpoints and MITM
- [x] Standalone executables (PyInstaller) for Windows, macOS, Linux + built-in self-test
- [x] Unit + integration tests (68 cases, incl. 3-node source → MITM → destination and the live call)
- [x] MITM laptop: passive attack (sniffing, statistics, pattern, brute force, traffic analysis)
- [x] MITM laptop: active attack (tamper, replay, inject, key swap, session replay, drop)
- [x] MITM auto IP discovery on the phone hotspot (ARP scan, no manual IPs)
- [x] Weak RSA-256 proof-of-concept mode (AES-128 wrap) — current app behaviour
- [x] MITM factors the weak key with yafu and reassembles the intercepted call
- [ ] Final test on 3 laptops with a live call (see docs/LIVE_RUN_GUIDE.md)
- [x] PowerPoint (10 slides) and IEEE-format paper (fill in live results + partner name)
- [ ] Submit 2 days before the discussion

## Security notes / limitations

- Public keys must be exchanged and their **fingerprints compared out-of-band** (pinned keys). Without this,
  no scheme can stop an active MITM from substituting keys.
- The receiver sends a random challenge on every connection and the sender signs it into the handshake,
  so a recorded handshake + packets cannot be replayed on a new connection (tested).
- Educational project - not audited for production use.
