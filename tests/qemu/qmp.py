"""Tiny QMP client: screendump, send-key, quit.  python3 qmp.py SOCKET CMD [ARG]"""
import json
import socket
import sys


def call(sock_path, execute, arguments=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(sock_path)
    f = s.makefile("rw")
    f.readline()                                   # greeting
    for cmd in ({"execute": "qmp_capabilities"}, {"execute": execute, **({"arguments": arguments} if arguments else {})}):
        f.write(json.dumps(cmd) + "\n")
        f.flush()
        while True:
            msg = json.loads(f.readline())
            if "return" in msg or "error" in msg:
                break
    s.close()
    if "error" in msg:
        raise SystemExit(f"qmp error: {msg['error']}")


if __name__ == "__main__":
    sock, cmd = sys.argv[1], sys.argv[2]
    if cmd == "screendump":
        call(sock, "screendump", {"filename": sys.argv[3]})
    elif cmd == "key":
        call(sock, "send-key", {"keys": [{"type": "qcode", "data": sys.argv[3]}]})
    elif cmd == "quit":
        call(sock, "quit")
