# Live 3-laptop run: step-by-step guide

This build is a **proof of concept**: Laptop 1 and Laptop 3 hold a **live voice call**. The microphone is
captured in small chunks; each chunk is encrypted with AES-128, and the AES key is wrapped with a
deliberately weak **256-bit RSA** key. A man in the middle **auto-detects the two laptops** on the phone
hotspot, relays and captures the whole stream, then **factors the RSA key** (with yafu), recovers the AES
key, and **reassembles the entire call**.

| Laptop | Role | In the app choose |
|---|---|---|
| **Laptop 1** | Source (talks first) | **Voice endpoint** |
| **Laptop 2** | Man in the middle (attacker) | **Man in the middle** |
| **Laptop 3** | Destination (listens, replies) | **Voice endpoint** |

Both voice laptops send **only to Laptop 2's IP**. Laptop 2 relays to the real destination, captures
everything, and can decrypt it.

```
Laptop 1 --(to L2:12347)--> Laptop 2 --(to L3:12347)--> Laptop 3
Laptop 1 <--(to L1:12347)-- Laptop 2 <--(to L2:12348)-- Laptop 3
```

There are **no keys to generate and no passphrases** in this build — the weak RSA keypair is made
automatically for every call. The only extra thing Laptop 2 needs is the **yafu** factoring tool.

---

## Part A - The day before (all three laptops, ~5 min)

1. **Download** `SecureVoice-Windows.zip` from the GitHub repo (Releases, or Actions → build-executables →
   Artifacts). macOS: `SecureVoice-macOS.zip`. Linux: `SecureVoice-Linux.tar.gz`.
2. **Unzip** and double-click **SecureVoice.exe**.
   - Windows *"Windows protected your PC"* → **More info → Run anyway** (the file is not code-signed).
   - macOS: right-click → **Open** → **Open**.
3. Click **Run self-test** on the start screen. After ~15 s you should see **All checks passed** (it even
   checks a full live call end-to-end and that the MITM can factor a weak key and reassemble it — using a
   quick built-in factorer, so this step does not need yafu).
4. **Laptops 1 and 3 - microphone + speaker check:** record and play a few seconds in any voice-recorder
   app. On Windows allow desktop apps to use the microphone (Settings > Privacy & security > Microphone).

### Laptop 2 only - get yafu (needed to break a real 256-bit key)

1. Download **yafu** (search "yafu factoring download"; on Windows you get `yafu-x64.exe`).
2. Put `yafu-x64.exe` (or `yafu`) **in the same folder as `SecureVoice.exe`**, or anywhere on your PATH.
   The app finds it automatically. Without yafu, Laptop 2 can still relay and run the passive analysis, but
   the **Decrypt** button can only break very small keys.

Everything the app saves goes into a **SecureVoice** folder in your user folder
(`C:\Users\<you>\SecureVoice`): `inbox`, `captures`. The **Data folder** button opens it.

---

## Part B - Network (all three, ~5 min, on the day)

1. **Join the same network.** A phone hotspot is safest (campus Wi-Fi often blocks laptop-to-laptop
   traffic).
2. **Find each laptop's IP** and write them on the board:
   Windows `ipconfig` → **IPv4 Address**; macOS `ipconfig getifaddr en0`; Linux `hostname -I`.

   | Laptop 1 IP | Laptop 2 IP | Laptop 3 IP |
   |---|---|---|
   | ______ | ______ | ______ |
3. **Ping test** from Laptop 2 to the others. If a Windows firewall prompt appears when you start the app,
   tick **Private networks → Allow**.

---

## Part C - Start the apps (on the day)

Start **Laptop 2 first**, then Laptop 3, then Laptop 1.

### Laptop 2 - Man in the middle
1. Open SecureVoice → **Man in the middle**.
2. Click **Detect laptops on hotspot**. After a moment the **Laptop 1 IP** and **Laptop 3 IP** fields fill in
   automatically (three devices on the hotspot, so the other two are the laptops). If it finds nothing, make
   sure both laptops' apps are open, then retry — or type the IPs from the board. Leave the ports at **12347**
   and **12348**.
3. Attack mode **Pass**, then **Start relay**. The badge turns amber: *Relaying :12347 and :12348*. Once a
   call is flowing it shows the number of audio chunks captured.

### Laptop 3 - destination
1. **Voice endpoint**. In *Connection*: **Send to (IP)** = **Laptop 2's IP**, **Port 12348**,
   **Listen 12347**.
2. **Start listening** → badge *Listening (weak RSA-256)*. Incoming call audio plays automatically.

### Laptop 1 - source
1. **Voice endpoint**. In *Connection*: **Send to (IP)** = **Laptop 2's IP**, **Port 12347**,
   **Listen 12347**.
2. **Start listening**.

> The app remembers these settings, so next time you only press the Start buttons.

---

## Part D - Demo script (~10 min)

| # | On which laptop | Action | What to show |
|---|---|---|---|
| 1 | Laptop 1 | *Test tone* (under *Or send one clip*) | Laptop 3's Call & inbox: a clip arrives and plays. The link "works". |
| 2 | Laptop 1 | **Start call**, talk for a minute, then **End call** | Laptop 3 plays your voice in near real time. Laptop 2's status shows the audio chunks streaming through, and *Captured sessions* lists the call. |
| 3 | **Laptop 2** | **Analyze traffic** | The captured bytes look random (entropy ≈ 8, flat histogram): plain eavesdropping reads nothing. |
| 4 | **Laptop 2** | **Decrypt call** | yafu factors the 256-bit modulus (seconds to ~2 min), the panel shows the recovered primes p, q, the AES-128 key, and the number of chunks / duration, and writes `decrypted_by_mitm.wav`. |
| 5 | **Laptop 2** | **Play decrypted voice** | Laptop 2 plays back the exact call Laptop 1 made. **The MITM broke the cipher.** |
| 6 | Laptop 3 | **Start call** (reply) | Laptop 1 hears it; Laptop 2 can decrypt that direction too (full duplex). |

Talking points:
- **Why it breaks:** the RSA modulus is only 256 bits. Its public value travels on the wire, and a 256-bit
  number is factorable on a laptop in seconds-to-minutes. Recovering the two primes gives the private key,
  which unwraps the AES key, which decrypts every captured audio chunk of the call.
- **The fix in the real world:** RSA-2048+ (the modulus is infeasible to factor) and an authenticated key
  exchange so the MITM can't substitute keys. (The earlier 3-layer version of this project resisted exactly
  these attacks.)

If **Decrypt call** says it can't factor the key, yafu isn't installed next to `SecureVoice.exe` on Laptop 2
— see Part A.

---

## Part E - After the demo

1. Laptop 2: **Captures** → copy the folder (raw frames, the recovered `decrypted_by_mitm.wav`, analysis).
2. Note the factoring time and key values shown in the Decrypt panel for your write-up.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Activity: `send failed: timed out` / `refused` | Wrong IP or port; Laptop 2 not started; firewall; different networks. Ping first. |
| Laptop 2: `cannot reach <ip>:12347` | The destination laptop hasn't clicked *Start listening*, or its firewall blocks it. |
| **Decrypt call**: "could not factor the modulus (install yafu…)" | Put `yafu-x64.exe` next to `SecureVoice.exe` on Laptop 2. |
| Decrypt is slow | A 256-bit modulus can take up to a couple of minutes with yafu on a laptop; that's expected. |
| **Detect laptops** finds nothing | Start both endpoints first; on the hotspot only the three laptops should be connected. You can always type the IPs by hand. |
| Choppy or delayed call audio | Normal on a busy hotspot — audio is streamed over TCP through the MITM; move the laptops closer to the phone. |
| `Cannot listen on port 12347` | SecureVoice is already open in another window — close it. |
| No sound | Check the speaker/microphone permissions; sent clips are still saved: **Open** in the Call & inbox card. |

Developers can run the same thing from source: `python -m securevoice.gui`, or the command line
`python -m securevoice.cli run --peer-host <L2 IP> --peer-port 12347 --play` on the endpoints (type `call`
to start the live call) and `python -m securevoice.mitm --auto` on Laptop 2 (type `decrypt` to break the
captured call).
