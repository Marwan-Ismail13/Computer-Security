"""Command-line app: one laptop = listener + sender (full duplex).

    python -m securevoice.cli run --name laptop1 --peer-pub keys/laptop3_public.pem \
           --peer-host 192.168.1.20 --peer-port 12347 --listen-port 12347 --play

Commands inside the app:
    call [sec]  live call: stream the microphone for sec seconds (default 15)
    r [sec]     record (default 60 s) and send as one message
    f <file>    send an existing .wav file
    t           send a 2 s test tone (no microphone needed)
    q           quit
"""
import argparse
import sys
import threading
import time
from pathlib import Path

from . import audio
from .crypto_layers import fingerprint, load_private_key, load_public_key
from .node import AES_ONLY, FULL, WEAK_RSA, Node

MODE_MAP = {"weakrsa": WEAK_RSA, "full": FULL, "aes": AES_ONLY}


def main() -> None:
    ap = argparse.ArgumentParser(prog="securevoice.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="listen and send (full duplex)")
    r.add_argument("--peer-host", required=True, help="IP to send to (the MITM IP in the 3-laptop test)")
    r.add_argument("--peer-port", type=int, default=12347)
    r.add_argument("--listen-port", type=int, default=12347)
    r.add_argument("--inbox", default="inbox")
    r.add_argument("--play", action="store_true", help="play received messages")
    r.add_argument("--mode", choices=list(MODE_MAP), default="weakrsa",
                   help="weakrsa = breakable RSA-256 + AES-128 (default); full = 3 layers; aes = AES + passphrase")
    r.add_argument("--name", help="full/aes modes: uses keys/<name>_private.pem")
    r.add_argument("--peer-pub", help="full/aes modes: other side's public key (.pem)")
    r.add_argument("--passphrase", default="", help="shared passphrase for --mode aes")
    args = ap.parse_args()

    mode = MODE_MAP[args.mode]
    if mode == AES_ONLY and not args.passphrase:
        ap.error("--mode aes requires --passphrase")
    me = peer = None
    if mode in (FULL, AES_ONLY):
        try:
            me = load_private_key(Path("keys") / f"{args.name}_private.pem")
            peer = load_public_key(args.peer_pub)
            print("my public key fingerprint  :", fingerprint(me.public_key()))
            print("peer public key fingerprint:", fingerprint(peer))
            print("(compare these with the other laptop out-of-band!)")
        except (FileNotFoundError, TypeError):
            if mode == FULL:
                ap.error("--mode full needs --name and --peer-pub (key files)")
            print("AES-only mode: running without RSA keys (key comes from the passphrase)")

    def on_message(path, data):
        if args.play:
            try:
                audio.play_wav(data)
            except Exception as exc:        # no speaker / bad wav must not kill the listener
                print("playback failed:", exc)

    speaker = None
    if args.play:
        try:
            speaker = audio.SpeakerStream().start()      # plays incoming live-call audio
        except Exception as exc:
            print("speaker unavailable (call audio will not play):", exc)
    on_audio = speaker.feed if speaker else (lambda pcm: None)

    node = Node(me, peer, listen_port=args.listen_port, inbox=args.inbox, on_message=on_message,
                on_audio=on_audio, mode=mode, passphrase=args.passphrase)
    node.start()
    labels = {WEAK_RSA: "weak RSA-256 + AES-128 (breakable)", AES_ONLY: "AES-only (1 layer)",
              FULL: "full (3 layers)"}
    print(f"security mode: {labels[mode]}")

    def send(data: bytes):
        try:
            node.send(args.peer_host, args.peer_port, data)
            print(f"sent {len(data)} bytes to {args.peer_host}:{args.peer_port}")
        except Exception as exc:
            print("send failed:", exc)

    print(__doc__.split("Commands inside the app:")[1])
    try:
        while True:
            parts = input("> ").strip().split()
            if not parts:
                continue
            cmd = parts[0].lower()
            if cmd == "q":
                break
            elif cmd == "call":
                secs = float(parts[1]) if len(parts) > 1 else 15.0
                try:
                    mic = audio.MicStream().start()
                except Exception as exc:
                    print("microphone unavailable:", exc)
                    continue
                stop = threading.Event()
                print(f"calling {args.peer_host}:{args.peer_port} for {secs:.0f} s - speak now "
                      "(Ctrl-C to hang up early)")
                t = threading.Thread(target=lambda: node.stream_call(
                    args.peer_host, args.peer_port, mic.read, stop_event=stop,
                    on_stat=None), daemon=True)
                t.start()
                try:
                    time.sleep(secs)
                except KeyboardInterrupt:
                    pass
                stop.set(); mic.stop(); t.join(timeout=5)
                print("call ended")
            elif cmd == "r":
                secs = float(parts[1]) if len(parts) > 1 else 60.0
                print(f"recording {secs:.0f} s ... speak now")
                send(audio.record_wav(secs))
            elif cmd == "f" and len(parts) > 1:
                send(Path(" ".join(parts[1:])).read_bytes())
            elif cmd == "t":
                send(audio.make_test_wav(2.0))
            else:
                print("unknown command (call [sec] / r [sec] / f <file> / t / q)")
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        if speaker:
            speaker.stop()
        node.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
