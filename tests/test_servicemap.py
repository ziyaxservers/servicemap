import pytest

import servicemap as sm


class FakeSocket:
    def __init__(self, response=b""):
        self.response = response
        self.sent = b""
        self.closed = False

    def sendall(self, data):
        self.sent += data

    def recv(self, n=1024):
        chunk, self.response = self.response[:n], self.response[n:]
        return chunk

    def settimeout(self, t):
        pass

    def close(self):
        self.closed = True


def fake_connect(response):
    sock = FakeSocket(response)
    return lambda *a, **k: sock


# --- parse_targets ---------------------------------------------------------

def test_parse_targets_known_and_explicit():
    assert sm.parse_targets(["22", "80", "8080:http"]) == [
        (22, "ssh"), (80, "http"), (8080, "http")]


def test_parse_targets_unknown_port_defaults_to_http():
    assert sm.parse_targets(["9999"]) == [(9999, "http")]


# --- probes (fake socket) --------------------------------------------------

def test_probe_http_parses_server_and_status(monkeypatch):
    resp = b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nX-Powered-By: PHP/8.3\r\n\r\n"
    monkeypatch.setattr(sm, "connect", fake_connect(resp))
    out = sm.probe_http("h", 80, 1.0, False)
    assert out["confirmed"] == "http"
    assert out["version"] == "nginx/1.25.3"
    assert out["details"]["status"] == "200"
    assert out["details"]["x-powered-by"] == "PHP/8.3"


def test_probe_ssh_banner(monkeypatch):
    monkeypatch.setattr(sm, "connect", fake_connect(b"SSH-2.0-OpenSSH_9.6\r\n"))
    out = sm.probe_ssh("h", 22, 1.0, False)
    assert out["confirmed"] == "ssh" and "OpenSSH_9.6" in out["version"]


def test_probe_redis_unauth_is_flagged(monkeypatch):
    monkeypatch.setattr(sm, "connect", fake_connect(b"# Server\r\nredis_version:7.2.4\r\n"))
    out = sm.probe_redis("h", 6379, 1.0, False)
    assert out["confirmed"] == "redis" and out["version"] == "7.2.4"
    assert any("exposed" in w for w in out["warnings"])


def test_probe_redis_noauth(monkeypatch):
    monkeypatch.setattr(sm, "connect", fake_connect(b"-NOAUTH Authentication required.\r\n"))
    out = sm.probe_redis("h", 6379, 1.0, False)
    assert out["confirmed"] == "redis" and out["details"]["auth"] == "required"


def test_probe_memcached(monkeypatch):
    monkeypatch.setattr(sm, "connect", fake_connect(b"VERSION 1.6.21\r\n"))
    out = sm.probe_memcached("h", 11211, 1.0, False)
    assert out["confirmed"] == "memcached" and out["version"] == "1.6.21"
    assert any("exposed" in w for w in out["warnings"])


# --- run_probe -------------------------------------------------------------

def test_run_probe_unknown_service():
    p = sm.run_probe("h", 1234, "gopher", 1.0)
    assert p.error and "no probe" in p.error


def test_run_probe_success(monkeypatch):
    monkeypatch.setattr(sm, "connect", fake_connect(b"SSH-2.0-OpenSSH_9.6\r\n"))
    p = sm.run_probe("h", 22, "ssh", 1.0)
    assert p.confirmed == "ssh" and p.error == ""
