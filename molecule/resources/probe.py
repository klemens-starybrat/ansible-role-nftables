#!/usr/bin/env python3
"""Check which packets get past the firewall.

Each argument reads PROTO/ADDRESS/PORT[@SOURCE]=reached|dropped. Nothing needs to
listen on the port: a refused connection also proves that the packet got through.
"""

import socket
import sys
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 5


def probe(proto, address, port, source):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, kind) as sock:
        sock.settimeout(TIMEOUT)
        if source:
            sock.bind((source, 0))
        try:
            sock.connect((address, int(port)))
            if proto == "udp":
                sock.send(b"probe")
                sock.recv(1)
        except ConnectionRefusedError:
            return "reached"
        except TimeoutError:
            return "dropped"
        return "reached"


def check(case):
    target, expected = case.rsplit("=", 1)
    target, _, source = target.partition("@")
    proto, address, port = target.split("/")
    result = probe(proto, address, port, source)
    return None if result == expected else f"{case}, but it was {result}"


with ThreadPoolExecutor(16) as pool:
    failures = [failure for failure in pool.map(check, sys.argv[1:]) if failure]
print("\n".join(failures) or "all as expected")
sys.exit(bool(failures))
