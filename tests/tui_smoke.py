"""Drive two real Ghost TUIs through Linux PTYs using a local JSONL directory."""
import errno
import fcntl
import json
import os
import pty
import re
import select
import socketserver
import struct
import subprocess
import sys
import termios
import threading
import time

records = {}
operations = []
lock = threading.Lock()

class Directory(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            request = json.loads(line)
            key = request["key"]
            with lock:
                operations.append((request["op"], key))
                if request["op"] == "set":
                    value = request["value"]
                    if len(value) > 128:
                        reply = {"ok": False, "error": "value too long"}
                    else:
                        records[key] = value
                        reply = {"ok": True, "key": key, "expires": time.time() + 300}
                elif request["op"] == "get":
                    if key in records:
                        reply = {"ok": True, "key": key, "value": records[key],
                                 "expires": time.time() + 300}
                    else:
                        reply = {"ok": False, "error": "not found"}
                else:
                    reply = {"ok": True, "key": key, "deleted": records.pop(key, None) is not None}
            self.wfile.write(json.dumps(reply).encode() + b"\n")

class Peer:
    def __init__(self, binary, env):
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        self.proc = subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave, env=env)
        os.close(slave)
        self.output = b""

    def type(self, text):
        os.write(self.master, text)

    def drain(self):
        while select.select([self.master], [], [], 0)[0]:
            try:
                data = os.read(self.master, 65536)
            except OSError as error:
                if error.errno == errno.EIO:
                    return
                raise
            if not data:
                return
            self.output = (self.output + data)[-2_000_000:]

    def close(self):
        if self.proc.poll() is None:
            try:
                self.type(b"\x03")
                self.proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        os.close(self.master)

def wait(peers, target, pattern, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for peer in peers:
            peer.drain()
        match = re.search(pattern, target.output)
        if match:
            return match
        if target.proc.poll() is not None:
            break
        time.sleep(0.04)
    raise AssertionError(f"Missing {pattern!r}: {target.output[-4000:]!r}")

def main():
    binary = os.path.abspath(sys.argv[1])
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Directory) as server:
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        env = dict(os.environ, GHOST_DISCOVERY_HOST="127.0.0.1",
                   GHOST_DISCOVERY_PORT=str(server.server_address[1]),
                   GHOST_DISCOVERY_PLAIN="true", GHOST_STUN="", GHOST_TURN_MODE="off", GHOST_SIGNAL_PORT="0")
        peers = []
        try:
            a = Peer(binary, env)
            peers.append(a)
            b = Peer(binary, env)
            peers.append(b)
            for peer in peers:
                wait(peers, peer, b"Ghost .* WebRTC chat", timeout=10)
            a.type(b"\t\r")
            code = wait(peers, a, rb"Room: (rtc-[0-9a-f]{32})").group(1)
            b.type(code + b"\t\t\r")
            for peer in peers:
                wait(peers, peer, b"Connected. Type a message and press Enter.")
            a.type(b"hello from host\r")
            wait(peers, b, b"Peer: hello from host")
            b.type(b"hello from joiner\r")
            wait(peers, a, b"Peer: hello from joiner")
            a.type(b"\x04")
            for peer in peers:
                wait(peers, peer, b"Disconnected")
            with lock:
                assert [op for op, _ in operations] == ["set", "get", "delete"], operations
                assert len({key for _, key in operations}) == 1, operations
                assert not records, records
            print("PASS: exactly one SET, one GET, one DELETE; direct signaling and two-way WebRTC chat")
        finally:
            for peer in peers:
                peer.close()
            server.shutdown()

if __name__ == "__main__":
    main()
