"""Run on two physical devices on distinct Internet connections.

Uses the real release chat CLI and the configured deployed TLS directory.
No loopback fixture, test directory, forced relay, or manual port mapping.
"""
import argparse
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["host", "join"])
    parser.add_argument("--binary", default="./chat.exe" if os.name == "nt" else "./chat")
    parser.add_argument("--room", help="Room code; host generates one if omitted")
    args = parser.parse_args()
    room = args.room
    if args.role == "join" and not room:
        room = input("Room code: ").strip()
    command = [args.binary, "-wait", "5m"]
    if room:
        if not re.fullmatch(r"rtc-[0-9a-f]{32}", room):
            raise RuntimeError("Invalid room code")
        command += ["-room", room]
    command.append(args.role)
    env = dict(os.environ, GHOST_ICE_RELAY_ONLY="", GHOST_TURN_URLS="")
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
    events = queue.Queue()

    def read():
        try:
            for line in proc.stdout:
                events.put(line.rstrip("\r\n"))
        finally:
            events.put(None)

    threading.Thread(target=read, daemon=True).start()
    deadline = time.monotonic() + 310
    own = secrets.token_hex(16)
    role = args.role
    other = "join" if role == "host" else "host"
    prefix = "ghost-wan-v1/"
    own_message = prefix + role + "/" + own
    own_ack = prefix + "ack/" + own
    sent = connected = saw_challenge = saw_ack = False
    route = None
    peer_token = None

    def send(msg):
        proc.stdin.write(msg + "\n")
        proc.stdin.flush()

    try:
        while time.monotonic() < deadline:
            try:
                line = events.get(timeout=max(.1, min(1, deadline-time.monotonic())))
            except queue.Empty:
                continue
            if line is None:
                raise RuntimeError("Chat process exited before both directions were verified")
            if line.startswith("Discovery endpoint:"):
                print("Using configured discovery endpoint", flush=True)
            elif line.startswith("Room: "):
                print(line, flush=True)
            elif line.startswith("ICE route: "):
                route = line.removeprefix("ICE route: ")
                print(line, flush=True)
                if not route.startswith("direct-public "):
                    raise RuntimeError("Not a public direct candidate pair")
            elif line.startswith("ICE state:"):
                print(line, flush=True)
            elif line.startswith("Connected."):
                if route is None:
                    raise RuntimeError("No selected ICE route evidence")
                connected = True
                if not sent:
                    send(own_message)
                    sent = True
            elif line.startswith("Peer: "):
                msg = json.loads(line.removeprefix("Peer: "))
                challenge = re.fullmatch(re.escape(prefix + other + "/") + r"([0-9a-f]{32})", msg)
                if challenge:
                    peer_token = challenge.group(1)
                    saw_challenge = True
                    send(prefix + "ack/" + peer_token)
                elif msg == own_ack:
                    saw_ack = True
            elif line.startswith("error:"):
                raise RuntimeError("Ghost reported a connection failure; inspect the local application log")
            if connected and sent and saw_challenge and saw_ack:
                # Both peers must run the test; each verifies an independently
                # random challenge and its corresponding round-trip response.
                print("PASS: public direct ICE pair; fresh challenge delivered and acknowledged in both directions", flush=True)
                time.sleep(3)
                return
        raise RuntimeError("WAN acceptance timeout")
    finally:
        if proc.poll() is None:
            try:
                send("/quit")
                proc.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
