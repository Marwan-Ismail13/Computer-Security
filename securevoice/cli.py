"""Command-line app: one laptop = listener + sender (full duplex).

    python -m securevoice.cli run --name laptop1 --peer-pub keys/laptop3_public.pem \
           --peer-host 192.168.1.20 --peer-port 12347 --listen-port 12347 --play

Commands inside the app:
    r          record until you press Enter (any length), then send
    r <sec>    record exactly <sec> seconds, then send
    f <file>   send an audio file (.mp3 .wav .flac .ogg - converted automatically)
    t          send a 2 s test tone (no microphone needed)
    q          quit
"""
import argparse
import sys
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

    node = Node(me, peer, listen_port=args.listen_port, inbox=args.inbox, on_message=on_message,
                mode=mode, passphrase=args.passphrase)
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
            elif cmd == "r":
                try:
                    if len(parts) > 1:
                        secs = float(parts[1])
                        print(f"recording {secs:.0f} s ... speak now")
                        wav = audio.record_wav(secs)
                    else:
                        rec = audio.Recorder()
                        rec.start()
                        input("recording ... speak now, press ENTER to stop and send ")
                        wav = rec.stop()
                        print(f"recorded {rec.seconds():.1f} s")
                except Exception as exc:
                    print("recording failed:", exc)
                    continue
                if audio.wav_duration(wav) < 0.2:
                    print("nothing recorded, not sent")
                else:
                    send(wav)
            elif cmd == "f" and len(parts) > 1:
                path = " ".join(parts[1:]).strip().strip("\"'<>")
                try:
                    wav = audio.load_audio(path)
                except Exception as exc:
                    print("cannot load file:", exc)
                    continue
                print(f"converted to {audio.wav_duration(wav):.1f} s of mono 16 kHz audio")
                send(wav)
            elif cmd == "t":
                send(audio.make_test_wav(2.0))
            else:
                print("unknown command (r / r <sec> / f <file> / t / q)")
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        node.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
