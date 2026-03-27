#!/usr/bin/env python3
"""servicemap - identify services behind open ports with light protocol probes.

Where a plain scanner says "port 6379 open", servicemap connects and speaks just
enough of each protocol to confirm what is really there and pull a version:
HTTP(S), SSH, MySQL, Redis, MongoDB, FTP, SMTP. It also flags obviously exposed
services (e.g. Redis/Mongo with no auth). Standard library only.

Only probe hosts you own or are authorised to assess.
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field

DEFAULT_SERVICES = {
    21: "ftp", 22: "ssh", 25: "smtp", 80: "http", 443: "https",
    3306: "mysql", 6379: "redis", 11211: "memcached", 27017: "mongodb",
    8080: "http", 8443: "https",
}


@dataclass
class Probe:
    port: int
    guessed: str
    confirmed: str = ""
    version: str = ""
    details: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    error: str = ""


def recv(sock: socket.socket, n: int = 1024) -> bytes:
    try:
        return sock.recv(n)
    except (socket.timeout, OSError):
        return b""


def connect(host: str, port: int, timeout: float, tls: bool = False) -> socket.socket:
    sock = socket.create_connection((host, port), timeout)
    sock.settimeout(timeout)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


def probe_http(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout, tls)
    sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = recv(sock, 2048).decode("latin-1", "replace")
    sock.close()
    out = {"confirmed": "https" if tls else "http"}
    status = re.match(r"HTTP/1\.[01] (\d{3})", data)
    if status:
        out["details"] = {"status": status.group(1)}
    server = re.search(r"(?im)^server:\s*(.+)$", data)
    if server:
        out["version"] = server.group(1).strip()
    powered = re.search(r"(?im)^x-powered-by:\s*(.+)$", data)
    if powered:
        out.setdefault("details", {})["x-powered-by"] = powered.group(1).strip()
    return out


def probe_ssh(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout)
    banner = recv(sock, 256).decode("latin-1", "replace").strip()
    sock.close()
    if banner.startswith("SSH-"):
        return {"confirmed": "ssh", "version": banner}
    return {"confirmed": "", "details": {"banner": banner}}


def probe_ftp(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout)
    banner = recv(sock, 256).decode("latin-1", "replace").strip()
    sock.close()
    if banner.startswith("220"):
        return {"confirmed": "ftp", "version": banner[4:]}
    return {"confirmed": "", "details": {"banner": banner}}


def probe_smtp(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout)
    banner = recv(sock, 256).decode("latin-1", "replace").strip()
    sock.close()
    if banner.startswith("220"):
        return {"confirmed": "smtp", "version": banner[4:]}
    return {"confirmed": "", "details": {"banner": banner}}


def probe_redis(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout)
    sock.sendall(b"INFO server\r\n")
    data = recv(sock, 2048).decode("latin-1", "replace")
    out = {"confirmed": "", "details": {}, "warnings": []}
    if "redis_version" in data:
        out["confirmed"] = "redis"
        m = re.search(r"redis_version:([^\r\n]+)", data)
        if m:
            out["version"] = m.group(1)
        out["warnings"].append("Redis responds to INFO without auth - exposed instance")
    elif "NOAUTH" in data:
        out["confirmed"] = "redis"
        out["details"]["auth"] = "required"
    sock.close()
    return out


def probe_mysql(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout)
    data = recv(sock, 256)
    sock.close()
    if len(data) > 5 and data[4] == 0x0a:  # protocol version 10 handshake
        rest = data[5:]
        end = rest.find(b"\x00")
        version = rest[:end].decode("latin-1", "replace") if end != -1 else ""
        return {"confirmed": "mysql", "version": version}
    if b"is not allowed to connect" in data or b"Host" in data:
        return {"confirmed": "mysql", "details": {"note": "host not allowed"}}
    return {"confirmed": ""}


def probe_mongodb(host, port, timeout, tls) -> dict:
    # Minimal OP_QUERY for {isMaster:1} against admin.$cmd.
    import struct
    doc = b"\x10isMaster\x00\x01\x00\x00\x00\x00"
    body = struct.pack("<i", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1)
    full_doc = struct.pack("<i", len(doc) + 5) + doc + b"\x00"
    payload = body + full_doc
    header = struct.pack("<iiii", len(payload) + 16, 1, 0, 2004)
    out = {"confirmed": "", "warnings": []}
    try:
        sock = connect(host, port, timeout)
        sock.sendall(header + payload)
        data = recv(sock, 2048)
        sock.close()
    except OSError:
        return out
    if b"ismaster" in data.lower() or b"maxbsonobjectsize" in data.lower():
        out["confirmed"] = "mongodb"
        m = re.search(rb"version\x00[\x00-\xff]{0,4}([0-9][0-9.]+)", data)
        if m:
            out["version"] = m.group(1).decode("latin-1", "replace")
        out["warnings"].append("MongoDB answered isMaster without auth - check access control")
    return out


def probe_memcached(host, port, timeout, tls) -> dict:
    sock = connect(host, port, timeout)
    sock.sendall(b"version\r\n")
    data = recv(sock, 256).decode("latin-1", "replace").strip()
    sock.close()
    out = {"confirmed": "", "warnings": []}
    m = re.match(r"VERSION (.+)", data)
    if m:
        out["confirmed"] = "memcached"
        out["version"] = m.group(1).strip()
        out["warnings"].append("memcached answered without auth - exposed instance")
    return out


PROBES = {
    "http": (probe_http, False), "https": (probe_http, True),
    "ssh": (probe_ssh, False), "ftp": (probe_ftp, False), "smtp": (probe_smtp, False),
    "redis": (probe_redis, False), "mysql": (probe_mysql, False), "mongodb": (probe_mongodb, False),
    "memcached": (probe_memcached, False),
}


def run_probe(host: str, port: int, guessed: str, timeout: float) -> Probe:
    p = Probe(port=port, guessed=guessed)
    fn_tls = PROBES.get(guessed)
    if not fn_tls:
        p.error = f"no probe for {guessed}"
        return p
    fn, tls = fn_tls
    try:
        res = fn(host, port, timeout, tls)
    except (socket.timeout, ConnectionError, OSError, ssl.SSLError) as e:
        p.error = f"{type(e).__name__}: {e}"
        return p
    p.confirmed = res.get("confirmed", "")
    p.version = res.get("version", "")
    p.details = res.get("details", {})
    p.warnings = res.get("warnings", [])
    return p


def parse_targets(spec: list[str]) -> list[tuple[int, str]]:
    out = []
    for item in spec:
        if ":" in item:
            port, _, name = item.partition(":")
            out.append((int(port), name))
        else:
            port = int(item)
            out.append((port, DEFAULT_SERVICES.get(port, "http")))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fingerprint services behind open ports.")
    ap.add_argument("host")
    ap.add_argument("-p", "--ports", help="comma list like 22,80,6379 or 8080:http (default: common set)")
    ap.add_argument("-t", "--timeout", type=float, default=5.0)
    ap.add_argument("-j", "--json", action="store_true")
    ap.add_argument("--fail-on-exposed", action="store_true",
                    help="exit 1 if any probe reports an exposed/no-auth service")
    args = ap.parse_args(argv)

    if args.ports:
        targets = parse_targets(args.ports.split(","))
    else:
        targets = sorted(DEFAULT_SERVICES.items())

    results = [run_probe(args.host, port, guessed, args.timeout) for port, guessed in targets]
    exposed = any(r.warnings for r in results)

    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
        return 1 if (args.fail_on_exposed and exposed) else 0

    print(f"[*] {args.host}")
    for r in results:
        if r.error:
            print(f"  {r.port:<6} {r.guessed:<8} -- {r.error}")
            continue
        ident = r.confirmed or f"?{r.guessed}"
        print(f"  {r.port:<6} {ident:<9} {r.version}".rstrip())
        for k, v in r.details.items():
            print(f"         {k}: {v}")
        for w in r.warnings:
            print(f"         [!] {w}")
    return 1 if (args.fail_on_exposed and exposed) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
