#!/usr/bin/env python3
"""ProxyEnv Matrix - measure which proxy environment variables each HTTP client obeys.

Zero dependencies (Python 3.8+ standard library). Everything runs on loopback:
local test proxies and local target servers bind 127.0.0.1 on ephemeral ports,
and every client is launched as a subprocess with a controlled environment.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import html as _html
import importlib.util
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

__version__ = "1.0.0"

PROXY_ENV_KEYS = [
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
    "npm_config_proxy", "npm_config_https_proxy", "npm_config_noproxy",
    "npm_config_no_proxy", "NODE_USE_ENV_PROXY",
]

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


# --------------------------------------------------------------------------- servers

def _read_head(sock, limit=65536):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < limit:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        data += chunk
    return data


def _parse_head(data):
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    lines = head.split("\r\n")
    request_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    parts = request_line.split(" ")
    method = parts[0] if parts else ""
    target = parts[1] if len(parts) > 1 else ""
    return method, target, headers


class _BaseServer:
    role = "base"

    def __init__(self, tls_context=None):
        self.tls_context = tls_context
        self.events = []
        self._lock = threading.Lock()
        self._socks = []
        self._stop = threading.Event()
        self._threads = []
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(64)
        sock.settimeout(0.2)
        self.port = sock.getsockname()[1]
        self._socks.append(sock)
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s6.bind(("::1", self.port))
            s6.listen(64)
            s6.settimeout(0.2)
            self._socks.append(s6)
            self.ipv6 = True
        except OSError:
            self.ipv6 = False
        for s in self._socks:
            t = threading.Thread(target=self._accept_loop, args=(s,), daemon=True)
            t.start()
            self._threads.append(t)

    def _accept_loop(self, sock):
        while not self._stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._safe_handle, args=(conn, addr), daemon=True).start()

    def _safe_handle(self, conn, addr):
        try:
            conn.settimeout(5)
            self.handle(conn, addr)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def handle(self, conn, addr):
        raise NotImplementedError

    def record(self, event):
        event["t"] = time.time()
        with self._lock:
            self.events.append(event)

    def snapshot(self):
        with self._lock:
            return list(self.events)

    def close(self):
        self._stop.set()
        for s in self._socks:
            # Linux does not wake a thread blocked in accept() when another thread
            # closes the socket, and the port stays bound until accept() returns.
            # shutdown() wakes it so the port is released immediately.
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(1.0)


def _response(status="200 OK", body=b"proxyenv-matrix ok\n", ctype="text/plain"):
    return (
        "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
        % (status, ctype, len(body))
    ).encode("latin-1") + body


class TargetServer(_BaseServer):
    """Origin server. Records every request that reaches it, and whether a test proxy relayed it."""

    role = "target"

    def __init__(self, tls_context=None, relay_token=None):
        self.relay_token = relay_token
        super().__init__(tls_context)

    def handle(self, conn, addr):
        tls_conn = None
        if self.tls_context is not None:
            try:
                tls_conn = conn = self.tls_context.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                self.record({"kind": "tls-failed", "peer": addr[0], "error": str(exc)[:120]})
                return
        try:
            self._handle_http(conn, addr)
        finally:
            if tls_conn is not None:
                try:
                    tls_conn.close()
                except OSError:
                    pass

    def _handle_http(self, conn, addr):
        data = _read_head(conn)
        if not data:
            self.record({"kind": "empty", "peer": addr[0]})
            return
        method, target, headers = _parse_head(data)
        relayed = bool(self.relay_token) and headers.get("x-proxyenv-relay") == self.relay_token
        path = target
        if target.startswith("http://") or target.startswith("https://"):
            path = urlsplit(target).path or "/"
        self.record({
            "kind": "request",
            "method": method,
            "path": path,
            "host": headers.get("host", ""),
            "relayed": relayed,
            "peer": addr[0],
            "tls": self.tls_context is not None,
        })
        body = b"proxyenv-matrix target\n"
        try:
            conn.sendall(_response(body=body))
        except OSError:
            pass
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _is_loopback_host(host):
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _split_hostport(value, default_port):
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif value.count(":") == 1:
        host, port = value.split(":")
    else:
        host, port = value, ""
    try:
        port = int(port) if port else default_port
    except ValueError:
        port = default_port
    return host, port


class ProxyServer(_BaseServer):
    """Forward proxy. Records absolute-form HTTP requests and CONNECT tunnels.

    Plain HTTP requests for loopback hosts are relayed to the loopback origin with a
    secret marker header, so the origin can tell relayed hits from direct hits.
    CONNECT tunnels to loopback are spliced through; tunnels elsewhere are refused,
    which keeps every probe on this machine.
    """

    role = "proxy"

    def __init__(self, label, relay_token, targets):
        self.label = label
        self.relay_token = relay_token
        self.targets = targets  # {"http": port, "https": port}
        super().__init__()

    def handle(self, conn, addr):
        data = _read_head(conn)
        if not data:
            return
        method, target, headers = _parse_head(data)
        if method.upper() == "CONNECT":
            host, port = _split_hostport(target, 443)
            self.record({"kind": "connect", "host": host, "port": port, "target": target,
                         "proxy": self.label, "peer": addr[0]})
            if not _is_loopback_host(host):
                conn.sendall(_response("502 Bad Gateway", b"proxyenv-matrix: refusing non-loopback tunnel\n"))
                return
            try:
                upstream = socket.create_connection(("127.0.0.1", port), timeout=5)
            except OSError:
                upstream = None
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if upstream is None:
                return
            _splice(conn, upstream)
            return

        if target.startswith("http://") or target.startswith("https://"):
            parts = urlsplit(target)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            self.record({"kind": "forward", "method": method, "host": host, "port": port,
                         "path": path, "url": target, "proxy": self.label, "peer": addr[0]})
            if parts.scheme == "http" and _is_loopback_host(host):
                self._relay(conn, data, method, path, headers, port)
                return
            conn.sendall(_response(body=b"proxyenv-matrix proxy\n"))
            return

        self.record({"kind": "other", "method": method, "target": target, "proxy": self.label})
        conn.sendall(_response("400 Bad Request", b"proxyenv-matrix: not a proxy request\n"))

    def _relay(self, conn, data, method, path, headers, port):
        head_end = data.find(b"\r\n\r\n")
        rest = data[head_end + 4:] if head_end >= 0 else b""
        lines = ["%s %s HTTP/1.1" % (method, path)]
        for k, v in headers.items():
            if k in ("proxy-connection", "connection", "x-proxyenv-relay"):
                continue
            lines.append("%s: %s" % (k, v))
        lines.append("X-ProxyEnv-Relay: %s" % self.relay_token)
        lines.append("Connection: close")
        out = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + rest
        try:
            upstream = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            conn.sendall(_response("502 Bad Gateway", b"proxyenv-matrix: origin unreachable\n"))
            return
        try:
            upstream.sendall(out)
            upstream.settimeout(5)
            while True:
                chunk = upstream.recv(65536)
                if not chunk:
                    break
                conn.sendall(chunk)
        except OSError:
            pass
        finally:
            upstream.close()


def _splice(a, b):
    def pump(src, dst):
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    b.settimeout(10)
    a.settimeout(10)
    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join(10)
    try:
        b.close()
    except OSError:
        pass


class Harness:
    """Owns all local servers for one run and shuts them down cleanly."""

    def __init__(self):
        self.relay_token = os.urandom(8).hex()
        self.tmpdir = tempfile.mkdtemp(prefix="proxyenv-matrix-")
        self.http_target = TargetServer(relay_token=self.relay_token)
        self.https_target = None
        self.tls_error = None
        ctx = self._make_tls_context()
        if ctx is not None:
            self.https_target = TargetServer(tls_context=ctx, relay_token=self.relay_token)
        targets = {"http": self.http_target.port,
                   "https": self.https_target.port if self.https_target else None}
        self.proxy_a = ProxyServer("A", self.relay_token, targets)
        self.proxy_b = ProxyServer("B", self.relay_token, targets)
        self.servers = [s for s in (self.http_target, self.https_target, self.proxy_a, self.proxy_b) if s]

    def _make_tls_context(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.tls_error = "openssl not found; HTTPS cases skipped"
            return None
        cert = os.path.join(self.tmpdir, "cert.pem")
        key = os.path.join(self.tmpdir, "key.pem")
        try:
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            return ctx
        except Exception as exc:  # pragma: no cover - depends on openssl build
            self.tls_error = "could not create local TLS certificate: %s" % exc
            return None

    def clear(self):
        for s in self.servers:
            with s._lock:
                s.events.clear()

    def close(self):
        for s in self.servers:
            s.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


# --------------------------------------------------------------------------- clients

class Client:
    def __init__(self, cid, label, kind):
        self.id = cid
        self.label = label
        self.kind = kind
        self.available = False
        self.version = ""
        self.skip_reason = ""
        self.extra = {}


def _run(cmd, env=None, timeout=20, cwd=None):
    try:
        p = subprocess.run(cmd, env=env, timeout=timeout, cwd=cwd,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    except OSError as exc:
        return None, "", str(exc)


def _first_line(text):
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


PY_URLLIB = r"""
import sys, ssl, urllib.request
url = sys.argv[1]
ctx = ssl._create_unverified_context()
try:
    r = urllib.request.urlopen(url, timeout=8, context=ctx)
    sys.stdout.write(str(r.status))
except Exception as e:
    sys.stderr.write(repr(e))
    sys.exit(1)
"""

PY_REQUESTS = r"""
import sys, requests
try:
    import urllib3; urllib3.disable_warnings()
except Exception:
    pass
try:
    r = requests.get(sys.argv[1], timeout=8, verify=False)
    sys.stdout.write(str(r.status_code))
except Exception as e:
    sys.stderr.write(repr(e))
    sys.exit(1)
"""

PY_HTTPX = r"""
import sys, httpx
try:
    r = httpx.get(sys.argv[1], timeout=8, verify=False)
    sys.stdout.write(str(r.status_code))
except Exception as e:
    sys.stderr.write(repr(e))
    sys.exit(1)
"""

NODE_FETCH = r"""
const url = process.argv[1];
fetch(url).then(r => { console.log(r.status); }).catch(e => { console.error(String(e && e.cause ? e.cause : e)); process.exit(1); });
"""

GO_SOURCE = r"""
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	c := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	r, err := c.Get(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	io.Copy(io.Discard, r.Body)
	fmt.Println(r.StatusCode)
}
"""

RUBY_SOURCE = r"""
require 'net/http'
require 'uri'
require 'openssl'
uri = URI(ARGV[0])
begin
  http = Net::HTTP.new(uri.host, uri.port)
  if uri.scheme == 'https'
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
  end
  http.open_timeout = 8
  http.read_timeout = 8
  res = http.get(uri.request_uri)
  puts res.code
rescue => e
  STDERR.puts e.inspect
  exit 1
end
"""

PHP_SOURCE = r"""
<?php
$url = $argv[1];
if (function_exists('curl_init')) {
  $ch = curl_init($url);
  curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
  curl_setopt($ch, CURLOPT_TIMEOUT, 8);
  curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
  curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
  $r = curl_exec($ch);
  if ($r === false) { fwrite(STDERR, curl_error($ch)); exit(1); }
  echo curl_getinfo($ch, CURLINFO_HTTP_CODE);
} else {
  $ctx = stream_context_create(array('ssl' => array('verify_peer' => false, 'verify_peer_name' => false), 'http' => array('timeout' => 8)));
  $r = @file_get_contents($url, false, $ctx);
  if ($r === false) { fwrite(STDERR, 'stream failed'); exit(1); }
  echo 'ok';
}
"""


def _module_available(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def detect_clients(workdir, only=None):
    clients = []

    def add(cid, label, kind):
        c = Client(cid, label, kind)
        clients.append(c)
        return c

    c = add("curl", "curl", "curl")
    if shutil.which("curl"):
        c.available = True
        c.version = _first_line(_run(["curl", "--version"])[1])
    else:
        c.skip_reason = "curl not found"

    c = add("wget", "wget", "wget")
    if shutil.which("wget"):
        c.available = True
        c.version = _first_line(_run(["wget", "--version"])[1])
    else:
        c.skip_reason = "wget not found"

    c = add("git", "git ls-remote", "git")
    if shutil.which("git"):
        c.available = True
        c.version = _first_line(_run(["git", "--version"])[1])
    else:
        c.skip_reason = "git not found"

    c = add("python-urllib", "Python urllib", "python-urllib")
    c.available = True
    c.version = "Python " + platform.python_version()

    c = add("python-requests", "Python requests", "python-requests")
    if _module_available("requests"):
        c.available = True
        rc, out, _ = _run([sys.executable, "-c", "import requests;print(requests.__version__)"])
        c.version = "requests " + out.strip()
    else:
        c.skip_reason = "python package 'requests' not installed"

    c = add("python-httpx", "Python httpx", "python-httpx")
    if _module_available("httpx"):
        c.available = True
        rc, out, _ = _run([sys.executable, "-c", "import httpx;print(httpx.__version__)"])
        c.version = "httpx " + out.strip()
    else:
        c.skip_reason = "python package 'httpx' not installed"

    node = shutil.which("node")
    node_version = _first_line(_run(["node", "--version"])[1]) if node else ""
    for cid, label in (("node-fetch", "Node fetch (default)"),
                       ("node-fetch-env-proxy", "Node fetch (NODE_USE_ENV_PROXY=1)")):
        c = add(cid, label, cid)
        if node:
            c.available = True
            c.version = "Node " + node_version
        else:
            c.skip_reason = "node not found"

    c = add("go", "Go net/http", "go")
    if shutil.which("go"):
        src = os.path.join(workdir, "probe.go")
        with open(src, "w") as fh:
            fh.write(GO_SOURCE)
        binary = os.path.join(workdir, "probe-go" + (".exe" if os.name == "nt" else ""))
        env = dict(os.environ)
        env.setdefault("GOFLAGS", "-mod=mod")
        env["GOCACHE"] = os.path.join(workdir, "gocache")
        rc, out, err = _run(["go", "build", "-o", binary, src], env=env, timeout=180, cwd=workdir)
        if rc == 0 and os.path.exists(binary):
            c.available = True
            c.extra["binary"] = binary
            c.version = _first_line(_run(["go", "version"])[1])
        else:
            c.skip_reason = "go build failed: " + _first_line(err)
    else:
        c.skip_reason = "go not found"

    c = add("ruby", "Ruby Net::HTTP", "ruby")
    if shutil.which("ruby"):
        c.available = True
        c.version = _first_line(_run(["ruby", "--version"])[1])
        src = os.path.join(workdir, "probe.rb")
        with open(src, "w") as fh:
            fh.write(RUBY_SOURCE)
        c.extra["script"] = src
    else:
        c.skip_reason = "ruby not found"

    c = add("php", "PHP curl/streams", "php")
    if shutil.which("php"):
        c.available = True
        c.version = _first_line(_run(["php", "--version"])[1])
        src = os.path.join(workdir, "probe.php")
        with open(src, "w") as fh:
            fh.write(PHP_SOURCE)
        c.extra["script"] = src
    else:
        c.skip_reason = "php not found"

    c = add("npm", "npm", "npm")
    if shutil.which("npm"):
        rc, out, err = _run(["npm", "--version"], timeout=30)
        if rc == 0:
            c.available = True
            c.version = "npm " + out.strip()
        else:
            c.skip_reason = "npm failed to start"
    else:
        c.skip_reason = "npm not found"

    c = add("pip", "pip", "pip")
    rc, out, err = _run([sys.executable, "-m", "pip", "--version"], timeout=30)
    if rc == 0:
        # pip --version works even when pip is broken; check that a network command can at least import.
        rc2, out2, err2 = _run([sys.executable, "-m", "pip", "index", "versions", "--help"], timeout=30)
        if rc2 == 0:
            c.available = True
            c.version = _first_line(out)
        else:
            c.skip_reason = "pip is installed but cannot run (%s)" % (_first_line(err2.splitlines()[-1]) if err2 else "error")
            if err2.strip():
                c.skip_reason = "pip is installed but cannot run: " + err2.strip().splitlines()[-1][:120]
    else:
        c.skip_reason = "pip not installed for %s" % sys.executable

    if only:
        wanted = set(only)
        clients = [c for c in clients if c.id in wanted]
    return clients


# --------------------------------------------------------------------------- cases

def build_cases(harness, external_host):
    a = "http://127.0.0.1:%d" % harness.proxy_a.port
    b = "http://127.0.0.1:%d" % harness.proxy_b.port
    cases = []

    def case(cid, group, label, scheme, host, env, **kw):
        d = {"id": cid, "group": group, "label": label, "scheme": scheme, "host": host, "env": env}
        d.update(kw)
        cases.append(d)

    # Environment variable cases use a hostname that is not loopback, because Go (and
    # sometimes others) never proxy loopback destinations. The proxy answers these
    # requests itself and never forwards them off the machine.
    eh = external_host
    case("http_proxy_upper", "env", "HTTP_PROXY", "http", eh, {"HTTP_PROXY": a}, var="HTTP_PROXY")
    case("http_proxy_lower", "env", "http_proxy", "http", eh, {"http_proxy": a}, var="http_proxy")
    case("https_proxy_upper_for_http", "env", "HTTPS_PROXY on http://", "http", eh, {"HTTPS_PROXY": a}, var="HTTPS_PROXY")
    case("all_proxy_upper", "env", "ALL_PROXY", "http", eh, {"ALL_PROXY": a}, var="ALL_PROXY")
    case("all_proxy_lower", "env", "all_proxy", "http", eh, {"all_proxy": a}, var="all_proxy")
    case("conflict_http", "env", "HTTP_PROXY=A vs http_proxy=B", "http", eh,
         {"HTTP_PROXY": a, "http_proxy": b}, var="conflict", conflict=True)
    case("both_cases_http", "env", "HTTP_PROXY=http_proxy (same)", "http", eh,
         {"HTTP_PROXY": a, "http_proxy": a}, var="both")

    if harness.https_target is not None:
        case("https_proxy_upper", "env", "HTTPS_PROXY", "https", eh, {"HTTPS_PROXY": a}, var="HTTPS_PROXY")
        case("https_proxy_lower", "env", "https_proxy", "https", eh, {"https_proxy": a}, var="https_proxy")
        case("http_proxy_lower_for_https", "env", "http_proxy on https://", "https", eh, {"http_proxy": a}, var="http_proxy")
        case("all_proxy_for_https", "env", "ALL_PROXY on https://", "https", eh, {"ALL_PROXY": a}, var="ALL_PROXY")
        case("conflict_https", "env", "HTTPS_PROXY=A vs https_proxy=B", "https", eh,
             {"HTTPS_PROXY": a, "https_proxy": b}, var="conflict", conflict=True)
        case("both_cases_https", "env", "HTTPS_PROXY=https_proxy (same)", "https", eh,
             {"HTTPS_PROXY": a, "https_proxy": a}, var="both")

    # NO_PROXY cases: proxy variables are set in both cases (same value) so the result
    # only depends on how the client parses NO_PROXY.
    both_http = {"HTTP_PROXY": a, "http_proxy": a}
    both_https = {"HTTPS_PROXY": a, "https_proxy": a, "HTTP_PROXY": a, "http_proxy": a}
    sub = "probe.localhost"
    noproxy = [
        ("baseline_localhost", "no NO_PROXY (localhost)", "localhost", None, "baseline"),
        ("noproxy_localhost", "NO_PROXY=localhost", "localhost", "localhost", "bare-name"),
        ("baseline_ip", "no NO_PROXY (127.0.0.1)", "127.0.0.1", None, "baseline"),
        ("noproxy_ip", "NO_PROXY=127.0.0.1", "127.0.0.1", "127.0.0.1", "bare-ip"),
        ("noproxy_leading_dot", "NO_PROXY=.localhost (host localhost)", "localhost", ".localhost", "leading-dot"),
        ("noproxy_wildcard", "NO_PROXY=*.localhost (host localhost)", "localhost", "*.localhost", "wildcard"),
        ("baseline_subdomain", "no NO_PROXY (%s)" % sub, sub, None, "baseline"),
        ("noproxy_leading_dot_sub", "NO_PROXY=.localhost (host %s)" % sub, sub, ".localhost", "leading-dot"),
        ("noproxy_wildcard_sub", "NO_PROXY=*.localhost (host %s)" % sub, sub, "*.localhost", "wildcard"),
        ("noproxy_suffix_sub", "NO_PROXY=localhost (host %s)" % sub, sub, "localhost", "suffix"),
        ("noproxy_star", "NO_PROXY=*", "127.0.0.1", "*", "universal"),
        ("noproxy_cidr", "NO_PROXY=127.0.0.0/8", "127.0.0.1", "127.0.0.0/8", "cidr"),
        ("noproxy_upper_name", "no_proxy=localhost (lowercase name)", "localhost", "localhost", "lowercase-name"),
    ]
    for cid, label, host, rule, syntax in noproxy:
        env = dict(both_http)
        if rule is not None:
            env["no_proxy" if cid == "noproxy_upper_name" else "NO_PROXY"] = rule
        case(cid, "noproxy", label, "http", host, env, rule=rule, syntax=syntax)
    if harness.https_target is not None:
        for cid, label, host, rule, syntax in (
            ("baseline_https_ip", "no NO_PROXY (https 127.0.0.1)", "127.0.0.1", None, "baseline"),
            ("noproxy_https_cidr", "NO_PROXY=127.0.0.0/8 (https)", "127.0.0.1", "127.0.0.0/8", "cidr"),
            ("noproxy_https_star", "NO_PROXY=* (https)", "127.0.0.1", "*", "universal"),
        ):
            env = dict(both_https)
            if rule is not None:
                env["NO_PROXY"] = rule
            case(cid, "noproxy", label, "https", host, env, rule=rule, syntax=syntax)
    return cases


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    out = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


def host_is_loopback(host):
    ips = resolve_host(host)
    if not ips:
        return False
    for ip in ips:
        try:
            if not ipaddress.ip_address(ip.split("%")[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


# --------------------------------------------------------------------------- probing

def clean_env(base=None):
    env = dict(os.environ if base is None else base)
    for k in list(env):
        if k in PROXY_ENV_KEYS or k.lower() in {p.lower() for p in PROXY_ENV_KEYS}:
            del env[k]
    return env


def client_command(client, url, scheme, token, workdir):
    kind = client.kind
    if kind == "curl":
        cmd = ["curl", "-sS", "-m", "8", "-o", os.devnull, "-w", "%{http_code}"]
        if scheme == "https":
            cmd.append("-k")
        return cmd + [url]
    if kind == "wget":
        cmd = ["wget", "-q", "-T", "8", "-t", "1", "-O", os.devnull]
        if scheme == "https":
            cmd.append("--no-check-certificate")
        return cmd + [url]
    if kind == "git":
        return ["git", "-c", "http.sslVerify=false", "ls-remote", url]
    if kind == "python-urllib":
        return [sys.executable, "-c", PY_URLLIB, url]
    if kind == "python-requests":
        return [sys.executable, "-c", PY_REQUESTS, url]
    if kind == "python-httpx":
        return [sys.executable, "-c", PY_HTTPX, url]
    if kind in ("node-fetch", "node-fetch-env-proxy"):
        return ["node", "-e", NODE_FETCH, url]
    if kind == "go":
        return [client.extra["binary"], url]
    if kind == "ruby":
        return ["ruby", client.extra["script"], url]
    if kind == "php":
        return ["php", client.extra["script"], url]
    if kind == "npm":
        return ["npm", "view", "proxyenv-matrix-probe", "--registry", url.rstrip("/") + "/",
                "--fetch-retries", "0", "--fetch-timeout", "6000", "--logs-max", "0"]
    if kind == "pip":
        return [sys.executable, "-m", "pip", "index", "versions", "proxyenv-matrix-probe",
                "--index-url", url.rstrip("/") + "/simple", "--retries", "0", "--timeout", "6",
                "--disable-pip-version-check"]
    raise ValueError(kind)


def client_env(client, case, base_env, workdir):
    env = clean_env(base_env)
    env.update(case["env"])
    if client.kind == "node-fetch-env-proxy":
        env["NODE_USE_ENV_PROXY"] = "1"
    if case["scheme"] == "https":
        env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
        env["PYTHONHTTPSVERIFY"] = "0"
        env["GIT_SSL_NO_VERIFY"] = "1"
    if client.kind == "git":
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    if client.kind == "npm":
        env["npm_config_cache"] = os.path.join(workdir, "npm-cache")
        env["npm_config_update_notifier"] = "false"
        env["npm_config_userconfig"] = os.path.join(workdir, "npmrc")
        env["npm_config_audit"] = "false"
        env["npm_config_fund"] = "false"
    if client.kind == "pip":
        env["PIP_CACHE_DIR"] = os.path.join(workdir, "pip-cache")
        env["PIP_NO_INPUT"] = "1"
    return env


def classify(harness, case, token, rc, out, err, loopback_dest):
    proxies = {"A": harness.proxy_a.snapshot(), "B": harness.proxy_b.snapshot()}
    hits = {}
    connect_hosts = []
    for label, events in proxies.items():
        for ev in events:
            if ev["kind"] == "forward" and token in ev.get("path", ""):
                hits.setdefault(label, []).append(ev)
            elif ev["kind"] == "connect":
                # CONNECT carries no path; probes run one at a time, so any CONNECT
                # seen during this probe belongs to it.
                hits.setdefault(label, []).append(ev)
                connect_hosts.append("%s:%s" % (ev["host"], ev["port"]))
    target = harness.https_target if case["scheme"] == "https" else harness.http_target
    direct = []
    relayed = []
    for ev in target.snapshot():
        if ev.get("kind") != "request":
            continue
        if token not in ev.get("path", "") and client_is_npm_or_pip_path(ev.get("path", ""), token) is False:
            continue
        (relayed if ev.get("relayed") else direct).append(ev)

    detail = {}
    if hits:
        labels = sorted(hits)
        outcome = "PROXY"
        if case.get("conflict"):
            if labels == ["A"]:
                detail["winner"] = "uppercase"
            elif labels == ["B"]:
                detail["winner"] = "lowercase"
            else:
                detail["winner"] = "both"
        via = set()
        for label in labels:
            for ev in hits[label]:
                via.add("CONNECT" if ev["kind"] == "connect" else "forward")
        detail["via"] = sorted(via)
        detail["proxy"] = labels
    elif direct:
        outcome = "DIRECT"
        detail["witness"] = "target"
    elif not loopback_dest and rc is not None:
        outcome = "DIRECT"
        detail["witness"] = "inferred"
        detail["note"] = ("proxy was not contacted; the destination name does not resolve to loopback "
                          "on this machine, so the direct attempt could not reach the local target")
    elif rc is None:
        outcome = "ERROR"
        detail["note"] = "client timed out or could not be started"
    else:
        outcome = "ERROR"
        detail["note"] = "neither the proxy nor the target saw this request"
    detail["exit_code"] = rc
    text = (err or "").strip() or (out or "").strip()
    if text:
        detail["client_output"] = text[-300:]
    return outcome, detail


def client_is_npm_or_pip_path(path, token):
    return token in path


def run_probe(harness, client, case, base_env, workdir, timeout, loopback_map):
    token = "t" + os.urandom(6).hex()
    if case["scheme"] == "https":
        port = harness.https_target.port
    else:
        port = harness.http_target.port
    url = "%s://%s:%d/%s" % (case["scheme"], case["host"], port, token)
    cmd = client_command(client, url, case["scheme"], token, workdir)
    env = client_env(client, case, base_env, workdir)
    harness.clear()
    rc, out, err = _run(cmd, env=env, timeout=timeout, cwd=workdir)
    time.sleep(0.05)
    loopback_dest = loopback_map.get(case["host"], False)
    outcome, detail = classify(harness, case, token, rc, out, err, loopback_dest)
    return {
        "client": client.id,
        "case": case["id"],
        "outcome": outcome,
        "url": url.replace(token, "<token>"),
        "detail": detail,
    }


# --------------------------------------------------------------------------- universal config

def _index(results):
    return {(r["client"], r["case"]): r for r in results}


def universal_config(report):
    idx = _index(report["results"])
    clients = [c for c in report["clients"] if c["available"]]
    ids = [c["id"] for c in clients]
    labels = {c["id"]: c["label"] for c in report["clients"]}
    warnings = []
    notes = []

    def outcome(cid, case):
        r = idx.get((cid, case))
        return r["outcome"] if r else None

    case_ids = {c["id"] for c in report["cases"]}
    http_probe_cases = [c for c in ("http_proxy_upper", "http_proxy_lower", "all_proxy_upper",
                                    "all_proxy_lower", "both_cases_http") if c in case_ids]

    proxy_capable = []
    never = []
    for cid in ids:
        if any(outcome(cid, k) == "PROXY" for k in http_probe_cases) or \
           any(outcome(cid, k) == "PROXY" for k in ("https_proxy_upper", "https_proxy_lower", "both_cases_https") if k in case_ids):
            proxy_capable.append(cid)
        else:
            never.append(cid)

    upper_only_ignored = [cid for cid in proxy_capable
                          if outcome(cid, "http_proxy_upper") != "PROXY" and outcome(cid, "http_proxy_lower") == "PROXY"]
    lower_only_ignored = [cid for cid in proxy_capable
                          if outcome(cid, "http_proxy_lower") != "PROXY" and outcome(cid, "http_proxy_upper") == "PROXY"]
    both_fail = [cid for cid in proxy_capable if "both_cases_http" in case_ids and outcome(cid, "both_cases_http") != "PROXY"]

    if upper_only_ignored:
        notes.append("These clients ignored uppercase HTTP_PROXY but obeyed lowercase http_proxy: "
                     + ", ".join(labels[c] for c in upper_only_ignored) + ". Setting both spellings to the same value covers them.")
    if lower_only_ignored:
        notes.append("These clients ignored lowercase http_proxy but obeyed uppercase HTTP_PROXY: "
                     + ", ".join(labels[c] for c in lower_only_ignored) + ".")
    if both_fail:
        warnings.append("Setting HTTP_PROXY and http_proxy together still did not proxy: "
                        + ", ".join(labels[c] for c in both_fail) + ".")

    for cid in ("conflict_http", "conflict_https"):
        winners = {}
        for c in proxy_capable:
            r = idx.get((c, cid))
            if r and r["outcome"] == "PROXY":
                winners.setdefault(r["detail"].get("winner", "?"), []).append(labels[c])
        if len(winners) > 1:
            parts = "; ".join("%s wins for %s" % (k, ", ".join(v)) for k, v in sorted(winners.items()))
            warnings.append("Mixed-case conflict (%s): clients disagree (%s). Keep uppercase and lowercase values identical."
                            % (report_case_label(report, cid), parts))

    if "node-fetch" in ids and "node-fetch" in never and "node-fetch-env-proxy" in proxy_capable:
        warnings.append("Node's built-in fetch ignored proxy environment variables unless NODE_USE_ENV_PROXY=1 was set.")
    for cid in never:
        if cid == "node-fetch" and "node-fetch-env-proxy" in proxy_capable:
            continue
        warnings.append("%s did not use the proxy in any environment-variable case." % labels[cid])

    # Loopback exemption: baseline NO_PROXY case on localhost / 127.0.0.1 is DIRECT although the client proxies external hosts.
    loopback_exempt = []
    for cid in proxy_capable:
        base = [outcome(cid, k) for k in ("baseline_ip", "baseline_localhost") if k in case_ids]
        if base and all(o == "DIRECT" for o in base):
            loopback_exempt.append(cid)
    if loopback_exempt:
        notes.append("These clients never send loopback destinations (localhost, 127.0.0.0/8) through the proxy, "
                     "even without NO_PROXY: " + ", ".join(labels[c] for c in loopback_exempt) + ".")

    # NO_PROXY syntax support
    syntax_cases = [
        ("noproxy_localhost", "localhost", "baseline_localhost"),
        ("noproxy_ip", "127.0.0.1", "baseline_ip"),
        ("noproxy_leading_dot", ".localhost", "baseline_localhost"),
        ("noproxy_wildcard", "*.localhost", "baseline_localhost"),
        ("noproxy_leading_dot_sub", ".localhost for a subdomain", "baseline_subdomain"),
        ("noproxy_wildcard_sub", "*.localhost for a subdomain", "baseline_subdomain"),
        ("noproxy_suffix_sub", "localhost for a subdomain", "baseline_subdomain"),
        ("noproxy_star", "*", "baseline_ip"),
        ("noproxy_cidr", "127.0.0.0/8", "baseline_ip"),
        ("noproxy_upper_name", "lowercase no_proxy", "baseline_localhost"),
    ]
    support = {}
    for cid_case, name, baseline in syntax_cases:
        if cid_case not in case_ids:
            continue
        honored, ignored, na = [], [], []
        for cid in proxy_capable:
            if cid in loopback_exempt:
                na.append(cid)
                continue
            b = outcome(cid, baseline)
            o = outcome(cid, cid_case)
            if b != "PROXY":
                na.append(cid)
            elif o == "DIRECT":
                honored.append(cid)
            elif o == "PROXY":
                ignored.append(cid)
            else:
                na.append(cid)
        support[cid_case] = {"rule": name, "honored": honored, "ignored": ignored, "not_applicable": na}
        if ignored and cid_case not in ("noproxy_upper_name",):
            warnings.append("NO_PROXY syntax '%s' was ignored by: %s." % (name, ", ".join(labels[c] for c in ignored)))

    if "noproxy_upper_name" in case_ids and "noproxy_localhost" in case_ids:
        lower_only = []
        for cid in proxy_capable:
            if cid in loopback_exempt:
                continue
            if outcome(cid, "baseline_localhost") == "PROXY" and outcome(cid, "noproxy_localhost") == "PROXY" \
                    and outcome(cid, "noproxy_upper_name") == "DIRECT":
                lower_only.append(cid)
        if lower_only:
            warnings.append("These clients ignored uppercase NO_PROXY but obeyed lowercase no_proxy: "
                            + ", ".join(labels[c] for c in lower_only) + ". Set both spellings.")

    https_lower_ignored = []
    if "https_proxy_upper" in case_ids:
        for cid in proxy_capable:
            if outcome(cid, "https_proxy_upper") == "PROXY" and outcome(cid, "https_proxy_lower") != "PROXY":
                https_lower_ignored.append(cid)
        if https_lower_ignored:
            notes.append("For https:// URLs these clients ignored lowercase https_proxy: "
                         + ", ".join(labels[c] for c in https_lower_ignored) + ".")

    placeholder = "http://PROXY_HOST:PROXY_PORT"
    bash = [
        "# Same value in both spellings: some clients read only one of them.",
        "export HTTP_PROXY=%s" % placeholder,
        "export http_proxy=%s" % placeholder,
        "export HTTPS_PROXY=%s" % placeholder,
        "export https_proxy=%s" % placeholder,
        "# Plain names and IPs; avoid '*.' wildcards and CIDR unless every client honored them.",
        "export NO_PROXY=localhost,127.0.0.1,::1",
        "export no_proxy=localhost,127.0.0.1,::1",
    ]
    node_flag = "node-fetch" in never and "node-fetch-env-proxy" in proxy_capable
    if node_flag:
        bash.append("# Node's built-in fetch and the env-proxy flag (Node 22.21+/24+).")
        bash.append("export NODE_USE_ENV_PROXY=1")
    ps = [
        "# Same value in both spellings: some clients read only one of them.",
        '$env:HTTP_PROXY = "%s"' % placeholder,
        '$env:http_proxy = "%s"' % placeholder,
        '$env:HTTPS_PROXY = "%s"' % placeholder,
        '$env:https_proxy = "%s"' % placeholder,
        '$env:NO_PROXY = "localhost,127.0.0.1,::1"',
        '$env:no_proxy = "localhost,127.0.0.1,::1"',
    ]
    if node_flag:
        ps.append('$env:NODE_USE_ENV_PROXY = "1"')

    return {
        "proxy_placeholder": placeholder,
        "bash": "\n".join(bash),
        "powershell": "\n".join(ps),
        "proxy_capable_clients": proxy_capable,
        "clients_never_proxied": never,
        "loopback_exempt_clients": loopback_exempt,
        "noproxy_support": support,
        "warnings": warnings,
        "notes": notes,
    }


def report_case_label(report, cid):
    for c in report["cases"]:
        if c["id"] == cid:
            return c["label"]
    return cid


# --------------------------------------------------------------------------- run

def run_matrix(only=None, timeout=15, external_host="example.test", progress=None):
    started = time.time()
    workdir = tempfile.mkdtemp(prefix="proxyenv-matrix-work-")
    base_env = dict(os.environ)
    try:
        clients = detect_clients(workdir, only)
        with Harness() as h:
            cases = build_cases(h, external_host)
            hosts = sorted({c["host"] for c in cases})
            loopback_map = {host: host_is_loopback(host) for host in hosts}
            resolution = {host: resolve_host(host) for host in hosts}
            results = []
            for client in clients:
                for case in cases:
                    if not client.available:
                        results.append({"client": client.id, "case": case["id"], "outcome": "SKIP",
                                        "detail": {"note": client.skip_reason}})
                        continue
                    if case["scheme"] == "https" and h.https_target is None:
                        results.append({"client": client.id, "case": case["id"], "outcome": "SKIP",
                                        "detail": {"note": h.tls_error}})
                        continue
                    if case["scheme"] == "https" and client.kind in ("npm", "pip"):
                        # package managers are probed over http only; keep runtime short
                        pass
                    results.append(run_probe(h, client, case, base_env, workdir, timeout, loopback_map))
                if progress:
                    progress(client)
            ports = {
                "http_proxy_a": h.proxy_a.port,
                "http_proxy_b": h.proxy_b.port,
                "target_http": h.http_target.port,
                "target_https": h.https_target.port if h.https_target else None,
            }
            tls_error = h.tls_error
        report = {
            "tool": "proxyenv-matrix",
            "version": __version__,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
            "platform": {"system": platform.system(), "release": platform.release(),
                         "machine": platform.machine(), "python": platform.python_version()},
            "harness": {"bind": "127.0.0.1 (+ ::1 for targets)", "ports": "ephemeral (port 0)",
                        "ports_used": ports, "tls_error": tls_error},
            "destinations": {
                host: {"addresses": resolution[host], "loopback": loopback_map[host],
                       "direct_witness": "local target server" if loopback_map[host] else
                       "inferred: proxy not contacted (name does not resolve to loopback here)"}
                for host in hosts},
            "clients": [{"id": c.id, "label": c.label, "available": c.available,
                         "version": c.version, "skip_reason": c.skip_reason} for c in clients],
            "cases": [{k: v for k, v in c.items() if k != "env"} | {"env": _mask_env(c["env"])} for c in cases],
            "results": results,
            "duration_seconds": None,
        }
        report["universal_config"] = universal_config(report)
        report["duration_seconds"] = round(time.time() - started, 2)
        return report
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _mask_env(env):
    # Ports are ephemeral and not secret, but normalize to the proxy label for readability.
    return dict(env)


# --------------------------------------------------------------------------- output

COLORS = {"PROXY": "\033[32m", "DIRECT": "\033[33m", "ERROR": "\033[31m", "SKIP": "\033[90m"}
SHORT = {"PROXY": "PROXY", "DIRECT": "DIRECT", "ERROR": "ERROR", "SKIP": "SKIP"}


def render_table(report, color=False):
    idx = _index(report["results"])
    lines = []
    clients = report["clients"]
    for group, title in (("env", "Proxy environment variables"), ("noproxy", "NO_PROXY rules")):
        cases = [c for c in report["cases"] if c["group"] == group]
        if not cases:
            continue
        headers = [c["label"] for c in cases]
        name_w = max([len("client")] + [len(c["label"]) for c in clients])
        col_w = [max(len(h), 6) for h in headers]
        lines.append(title)
        lines.append("-" * len(title))
        head = "client".ljust(name_w) + " | " + " | ".join(h.center(w) for h, w in zip(headers, col_w))
        lines.append(head)
        lines.append("-" * name_w + "-+-" + "-+-".join("-" * w for w in col_w))
        for cl in clients:
            cells = []
            for c, w in zip(cases, col_w):
                r = idx.get((cl["id"], c["id"]))
                o = r["outcome"] if r else "-"
                txt = SHORT.get(o, o)
                if r and o == "PROXY" and r["detail"].get("winner") in ("uppercase", "lowercase"):
                    txt = "PROXY:" + ("UP" if r["detail"]["winner"] == "uppercase" else "LOW")
                cell = txt.center(max(w, len(txt)))
                if color and o in COLORS:
                    cell = COLORS[o] + cell + "\033[0m"
                cells.append(cell)
            lines.append(cl["label"].ljust(name_w) + " | " + " | ".join(cells))
        lines.append("")
    skipped = [c for c in clients if not c["available"]]
    if skipped:
        lines.append("Skipped clients:")
        for c in skipped:
            lines.append("  - %s: %s" % (c["label"], c["skip_reason"]))
        lines.append("")
    lines.append("Destinations:")
    for host, info in report["destinations"].items():
        lines.append("  - %s -> %s (%s)" % (host, ", ".join(info["addresses"]) or "unresolved",
                                             "loopback, direct hits witnessed by local target" if info["loopback"]
                                             else "not loopback, DIRECT means the proxy was not contacted"))
    lines.append("")
    uc = report["universal_config"]
    lines.append("Universal config (bash/zsh):")
    lines.append(uc["bash"])
    lines.append("")
    lines.append("Universal config (PowerShell):")
    lines.append(uc["powershell"])
    if uc["warnings"]:
        lines.append("")
        lines.append("Warnings:")
        for w in uc["warnings"]:
            lines.append("  ! " + w)
    if uc["notes"]:
        lines.append("")
        lines.append("Notes:")
        for n in uc["notes"]:
            lines.append("  - " + n)
    return "\n".join(lines)


def render_html(report):
    data = json.dumps(report).replace("</", "\\u003c/")
    idx = _index(report["results"])
    clients = report["clients"]

    def table(group):
        cases = [c for c in report["cases"] if c["group"] == group]
        out = ["<table><thead><tr><th>client</th>"]
        for c in cases:
            out.append("<th>%s</th>" % _html.escape(c["label"]))
        out.append("</tr></thead><tbody>")
        for cl in clients:
            out.append("<tr><th>%s</th>" % _html.escape(cl["label"]))
            for c in cases:
                r = idx.get((cl["id"], c["id"]))
                o = r["outcome"] if r else "-"
                txt = o
                if r and o == "PROXY" and r["detail"].get("winner") in ("uppercase", "lowercase"):
                    txt += " (%s)" % r["detail"]["winner"]
                note = _html.escape((r or {}).get("detail", {}).get("note", "") or "")
                out.append('<td class="%s" title="%s">%s</td>' % (o, note, _html.escape(txt)))
            out.append("</tr>")
        out.append("</tbody></table>")
        return "".join(out)

    uc = report["universal_config"]
    warn = "".join("<li>%s</li>" % _html.escape(w) for w in uc["warnings"]) or "<li>None</li>"
    notes = "".join("<li>%s</li>" % _html.escape(w) for w in uc["notes"]) or "<li>None</li>"
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyEnv Matrix report</title>
<style>
:root{--forest:#1F3329;--forest-deep:#13261D;--green:#344E41;--green-soft:#4E665A;--stone:#DAD7CD;--cream:#F3F0E8;--white:#FBFAF7;--sage:#B5C49C;--lime:#C5F06A}
*{box-sizing:border-box}
body{font:15px/1.6 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:var(--stone);color:var(--green);overflow-x:clip}
header.top{background:var(--forest);color:#F2F0EA;padding:40px 0 72px}
header.top .inner,main,footer .inner{max-width:1240px;margin:0 auto;padding:0 20px}
.eyebrow{font:500 12px/1 ui-monospace,Menlo,monospace;letter-spacing:.16em;text-transform:uppercase;color:var(--sage);margin:0 0 14px}
h1{margin:0 0 6px;font-size:clamp(32px,4vw,48px);letter-spacing:-.04em;font-weight:800}
.muted{color:rgba(218,215,205,.8)}
main{margin-top:-40px;min-width:0;max-width:100%%}
section.card{background:var(--cream);border:1px solid rgba(52,78,65,.06);border-radius:22px;padding:22px;margin:0 0 18px;box-shadow:0 18px 40px -28px rgba(19,38,29,.35)}
h2{font:500 12px/1.4 ui-monospace,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--green-soft);margin:0 0 14px}
.wrap{overflow:auto;border:1px solid rgba(52,78,65,.12);border-radius:16px;background:var(--white);max-width:100%%}
table{border-collapse:separate;border-spacing:0;width:100%%;font-size:12.5px}
th,td{border-bottom:1px solid rgba(52,78,65,.08);padding:8px;text-align:center;white-space:nowrap}
th{background:#EEECE8;color:var(--green);font-weight:600} tbody th{text-align:left;color:var(--forest)}
td{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;letter-spacing:.04em}
td.PROXY{background:#E3EBD3;color:#2C4A36} td.DIRECT{background:#F1E4C6;color:#6E5220}
td.ERROR{background:#F0D9CF;color:#8A4332} td.SKIP{color:#74716A}
pre{background:var(--forest-deep);color:#E6E3D8;border:1px solid rgba(181,196,156,.16);border-radius:16px;padding:16px 18px;overflow:auto;max-width:100%%;font-size:12.5px;line-height:1.7}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 18px;padding:6px;width:max-content;max-width:100%%;border-radius:999px;background:rgba(52,78,65,.07)}
button{background:transparent;color:var(--green);border:0;border-radius:999px;padding:9px 16px;cursor:pointer;font:600 14px/1 inherit}
button[aria-pressed=true]{background:var(--forest);color:#F2F0EA}
ul{padding-left:20px} li{margin:4px 0}
footer{background:var(--green);color:rgba(218,215,205,.86);padding:22px 0 26px;text-align:center;font-size:13.5px;margin-top:40px}
</style></head><body><header class="top"><div class="inner"><p class="eyebrow">Real-client proxy measurement</p><h1>ProxyEnv Matrix report</h1>
<p class="muted">Generated %s · %s · proxyenv-matrix %s</p></div></header><main>
<div class="filters" id="filters"><span class="muted">Highlight:</span>
<button data-o="ALL" aria-pressed="true">All</button><button data-o="PROXY">PROXY</button>
<button data-o="DIRECT">DIRECT</button><button data-o="ERROR">ERROR</button><button data-o="SKIP">SKIP</button></div>
<h2>Proxy environment variables</h2><div class="wrap">%s</div>
<h2>NO_PROXY rules</h2><div class="wrap">%s</div>
<h2>Universal config (bash/zsh)</h2><pre>%s</pre>
<h2>Universal config (PowerShell)</h2><pre>%s</pre>
<h2>Warnings</h2><ul>%s</ul><h2>Notes</h2><ul>%s</ul>
<script id="report-data" type="application/json">%s</script>
<script>
document.querySelectorAll('#filters button').forEach(function(b){b.addEventListener('click',function(){
 document.querySelectorAll('#filters button').forEach(function(x){x.setAttribute('aria-pressed', x===b ? 'true':'false');});
 var o=b.dataset.o; document.querySelectorAll('td').forEach(function(td){td.style.opacity = (o==='ALL'||td.classList.contains(o)) ? '1':'0.18';});
});});
</script>
</main>
<footer><div class="inner">© 2026 ProxyEnv Matrix. Designed &amp; Developed by Vesper Chen. | Email: chenruozhu0614@gmail.com</div></footer>
</body></html>
""" % (_html.escape(report["generated_at"]), _html.escape(report["platform"]["system"]), _html.escape(report["version"]),
       table("env"), table("noproxy"), _html.escape(uc["bash"]), _html.escape(uc["powershell"]),
       warn, notes, data)


def known_client_ids():
    """All client ids the matrix knows about, whether or not they are installed."""
    workdir = tempfile.mkdtemp(prefix="proxyenv-matrix-work-")
    try:
        return [c.id for c in detect_clients(workdir)]
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="proxyenv-matrix",
        description="Run local HTTP clients against loopback test proxies and show which proxy environment variables each one obeys.")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--html", metavar="PATH", help="write a self-contained HTML report")
    parser.add_argument("--clients", help="comma-separated client ids to test (others are omitted)")
    parser.add_argument("--timeout", type=float, default=15, help="per-probe timeout in seconds (default 15)")
    parser.add_argument("--external-host", default="example.test",
                        help="non-loopback hostname used for environment-variable cases (default example.test)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--list-clients", action="store_true", help="list detected clients and exit")
    parser.add_argument("--version", action="version", version="proxyenv-matrix " + __version__)
    args = parser.parse_args(argv)

    only = [c.strip() for c in args.clients.split(",") if c.strip()] if args.clients else None
    if only is not None:
        known = known_client_ids()
        unknown = [c for c in only if c not in known]
        if unknown or not only:
            if unknown:
                sys.stderr.write("proxyenv-matrix: error: unknown client id(s): %s\n" % ", ".join(unknown))
            else:
                sys.stderr.write("proxyenv-matrix: error: --clients was given but no client ids were listed\n")
            sys.stderr.write("valid client ids: %s\n" % ", ".join(known))
            return 2
    if args.list_clients:
        workdir = tempfile.mkdtemp(prefix="proxyenv-matrix-work-")
        try:
            for c in detect_clients(workdir, only):
                print("%-22s %-10s %s" % (c.id, "found" if c.available else "missing",
                                          c.version if c.available else c.skip_reason))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        return 0

    report = run_matrix(only=only, timeout=args.timeout, external_host=args.external_host)
    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(render_html(report))
        except OSError as exc:
            sys.stderr.write("proxyenv-matrix: error: cannot write HTML report to %s: %s\n"
                             % (args.html, exc.strerror or exc))
            return 2
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
        print(render_table(report, color=color))
        if args.html:
            print("\nHTML report written to %s" % args.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
