"""Automated tests for proxyenv-matrix. Run with: python3 -m unittest discover -s tests -v"""

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import proxyenv_matrix as pem  # noqa: E402

HAVE_CURL = shutil.which("curl") is not None


def raw_request(port, payload, host="127.0.0.1", read=True):
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(payload)
    data = b""
    if read:
        s.settimeout(5)
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
    s.close()
    return data


def wait_for(predicate, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.h = pem.Harness()

    def tearDown(self):
        self.h.close()

    def test_servers_bind_loopback_ephemeral_ports(self):
        ports = [self.h.http_target.port, self.h.proxy_a.port, self.h.proxy_b.port]
        if self.h.https_target:
            ports.append(self.h.https_target.port)
        for p in ports:
            self.assertGreater(p, 0)
        self.assertEqual(len(ports), len(set(ports)))

    def test_target_records_direct_request(self):
        resp = raw_request(self.h.http_target.port, b"GET /direct-token HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        self.assertIn(b"200 OK", resp)
        events = self.h.http_target.snapshot()
        self.assertTrue(any(e.get("path") == "/direct-token" and not e.get("relayed") for e in events))

    def test_target_listens_on_ipv6_loopback_too(self):
        if not self.h.http_target.ipv6:
            self.skipTest("no IPv6 loopback")
        raw_request(self.h.http_target.port, b"GET /v6 HTTP/1.1\r\nHost: localhost\r\n\r\n", host="::1")
        self.assertTrue(wait_for(lambda: any(e.get("path") == "/v6" for e in self.h.http_target.snapshot())))

    def test_http_proxy_records_absolute_form_and_relays_loopback(self):
        url = "http://127.0.0.1:%d/via-proxy" % self.h.http_target.port
        resp = raw_request(self.h.proxy_a.port, ("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % url).encode())
        self.assertIn(b"proxyenv-matrix target", resp)
        pev = self.h.proxy_a.snapshot()
        self.assertEqual(pev[0]["kind"], "forward")
        self.assertEqual(pev[0]["path"], "/via-proxy")
        self.assertEqual(pev[0]["host"], "127.0.0.1")
        self.assertTrue(wait_for(lambda: any(e.get("path") == "/via-proxy" for e in self.h.http_target.snapshot())))
        relayed = [e for e in self.h.http_target.snapshot() if e.get("path") == "/via-proxy"]
        self.assertTrue(relayed[0]["relayed"], "relayed hit must be marked so it is not counted as DIRECT")

    def test_http_proxy_does_not_forward_non_loopback(self):
        resp = raw_request(self.h.proxy_a.port, b"GET http://example.test:80/offbox HTTP/1.1\r\nHost: example.test\r\n\r\n")
        self.assertIn(b"proxyenv-matrix proxy", resp)
        self.assertEqual(self.h.proxy_a.snapshot()[0]["host"], "example.test")
        self.assertFalse(self.h.http_target.snapshot())

    def test_connect_proxy_records_tunnel_and_splices_loopback(self):
        s = socket.create_connection(("127.0.0.1", self.h.proxy_a.port), timeout=5)
        target = "127.0.0.1:%d" % self.h.http_target.port
        s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
        s.settimeout(5)
        head = s.recv(4096)
        self.assertIn(b"200 Connection Established", head)
        s.sendall(b"GET /tunnelled HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        data = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        self.assertIn(b"proxyenv-matrix target", data)
        ev = self.h.proxy_a.snapshot()[0]
        self.assertEqual(ev["kind"], "connect")
        self.assertEqual(ev["port"], self.h.http_target.port)

    def test_connect_proxy_refuses_non_loopback_tunnel(self):
        resp = raw_request(self.h.proxy_b.port, b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
        self.assertIn(b"502", resp)
        ev = self.h.proxy_b.snapshot()[0]
        self.assertEqual((ev["kind"], ev["host"], ev["port"]), ("connect", "example.test", 443))

    def test_https_target_records_tls_client(self):
        if not self.h.https_target:
            self.skipTest("no TLS")
        import ssl
        ctx = ssl._create_unverified_context()
        raw = socket.create_connection(("127.0.0.1", self.h.https_target.port), timeout=5)
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            tls.sendall(b"GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n")
            data = tls.recv(65536)
        self.assertIn(b"200 OK", data)
        self.assertTrue(wait_for(lambda: any(e.get("path") == "/secure" and e.get("tls") for e in self.h.https_target.snapshot())))

    def test_clean_shutdown_releases_ports(self):
        port = self.h.proxy_a.port
        self.h.close()
        time.sleep(0.1)
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        finally:
            s.close()

    def test_clear_resets_events(self):
        raw_request(self.h.http_target.port, b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n")
        self.assertTrue(self.h.http_target.snapshot())
        self.h.clear()
        self.assertEqual(self.h.http_target.snapshot(), [])


class EnvTests(unittest.TestCase):
    def test_clean_env_removes_all_proxy_variables(self):
        base = {"PATH": "/bin", "HTTP_PROXY": "a", "http_proxy": "b", "HTTPS_PROXY": "c", "https_proxy": "d",
                "ALL_PROXY": "e", "all_proxy": "f", "NO_PROXY": "g", "no_proxy": "h",
                "npm_config_proxy": "i", "NODE_USE_ENV_PROXY": "1", "HOME": "/home/x"}
        env = pem.clean_env(base)
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/home/x"})

    def test_cases_cover_required_matrix(self):
        with pem.Harness() as h:
            cases = pem.build_cases(h, "example.test")
        ids = {c["id"] for c in cases}
        for required in ("http_proxy_upper", "http_proxy_lower", "https_proxy_upper", "https_proxy_lower",
                         "all_proxy_upper", "conflict_http", "conflict_https", "noproxy_localhost", "noproxy_ip",
                         "noproxy_leading_dot", "noproxy_wildcard", "noproxy_star", "noproxy_cidr"):
            if required.startswith("https") or required == "conflict_https":
                if not shutil.which("openssl"):
                    continue
            self.assertIn(required, ids)
        conflict = [c for c in cases if c["id"] == "conflict_http"][0]
        self.assertNotEqual(conflict["env"]["HTTP_PROXY"], conflict["env"]["http_proxy"])

    def test_loopback_detection(self):
        self.assertTrue(pem.host_is_loopback("127.0.0.1"))
        self.assertTrue(pem.host_is_loopback("localhost"))
        self.assertTrue(pem._is_loopback_host("probe.localhost"))
        self.assertFalse(pem._is_loopback_host("example.test"))
        self.assertEqual(pem._split_hostport("example.test:443", 80), ("example.test", 443))
        self.assertEqual(pem._split_hostport("[::1]:8443", 443), ("::1", 8443))


@unittest.skipUnless(HAVE_CURL, "curl is required for live probe tests")
class LiveProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pem.run_matrix(only=["curl", "python-urllib"], timeout=15)
        cls.idx = {(r["client"], r["case"]): r for r in cls.report["results"]}

    def outcome(self, client, case):
        return self.idx[(client, case)]["outcome"]

    def test_curl_ignores_uppercase_http_proxy_and_obeys_lowercase(self):
        self.assertEqual(self.outcome("curl", "http_proxy_upper"), "DIRECT")
        self.assertEqual(self.outcome("curl", "http_proxy_lower"), "PROXY")

    def test_urllib_obeys_uppercase_http_proxy(self):
        self.assertEqual(self.outcome("python-urllib", "http_proxy_upper"), "PROXY")

    def test_https_connect_recorded_as_proxy(self):
        if ("curl", "https_proxy_lower") not in self.idx:
            self.skipTest("no TLS target")
        r = self.idx[("curl", "https_proxy_lower")]
        self.assertEqual(r["outcome"], "PROXY")
        self.assertIn("CONNECT", r["detail"]["via"])

    def test_conflict_reports_winner(self):
        r = self.idx[("curl", "conflict_http")]
        self.assertEqual(r["outcome"], "PROXY")
        self.assertEqual(r["detail"]["winner"], "lowercase")

    def test_direct_hit_witnessed_by_target_for_noproxy(self):
        r = self.idx[("curl", "noproxy_ip")]
        self.assertEqual(r["outcome"], "DIRECT")
        self.assertEqual(r["detail"]["witness"], "target")
        self.assertEqual(self.outcome("curl", "baseline_ip"), "PROXY")

    def test_noproxy_star_bypasses(self):
        self.assertEqual(self.outcome("curl", "noproxy_star"), "DIRECT")

    def test_missing_client_is_skip(self):
        report = pem.run_matrix(only=["ruby", "php", "python-httpx"], timeout=10)
        for c in report["clients"]:
            if not c["available"]:
                outcomes = {r["outcome"] for r in report["results"] if r["client"] == c["id"]}
                self.assertEqual(outcomes, {"SKIP"})

    def test_universal_config_sets_both_spellings(self):
        uc = self.report["universal_config"]
        for key in ("export HTTP_PROXY=", "export http_proxy=", "export HTTPS_PROXY=", "export https_proxy=",
                    "export NO_PROXY=", "export no_proxy="):
            self.assertIn(key, uc["bash"])
        self.assertIn("$env:http_proxy", uc["powershell"])
        self.assertIn("curl", uc["proxy_capable_clients"])
        self.assertTrue(any("uppercase HTTP_PROXY" in n for n in uc["notes"]))

    def test_servers_are_closed_after_run(self):
        ports = self.report["harness"]["ports_used"]
        for key in ("http_proxy_a", "target_http"):
            s = socket.socket()
            s.settimeout(1)
            try:
                result = s.connect_ex(("127.0.0.1", ports[key]))
            finally:
                s.close()
            self.assertNotEqual(result, 0, "port %s still open after run" % ports[key])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "proxyenv_matrix.py"), *args],
                              cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)

    def test_version_and_list(self):
        p = self.run_cli("--version")
        self.assertEqual(p.returncode, 0)
        self.assertIn("proxyenv-matrix", p.stdout.decode())
        p = self.run_cli("--list-clients")
        self.assertEqual(p.returncode, 0)
        self.assertIn("curl", p.stdout.decode())

    @unittest.skipUnless(HAVE_CURL, "curl required")
    def test_json_and_html_and_module_invocation(self):
        with tempfile.TemporaryDirectory() as d:
            html_path = os.path.join(d, "report.html")
            p = subprocess.run([sys.executable, "-m", "proxyenv_matrix", "--json", "--html", html_path,
                                "--clients", "curl"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertNotIn(b"SyntaxWarning", p.stderr)
            report = json.loads(p.stdout.decode())
            self.assertEqual(report["tool"], "proxyenv-matrix")
            self.assertEqual([c["id"] for c in report["clients"]], ["curl"])
            self.assertTrue(report["results"])
            self.assertIn("universal_config", report)
            with open(html_path, encoding="utf-8") as fh:
                page = fh.read()
            self.assertIn("ProxyEnv Matrix report", page)
            self.assertIn("report-data", page)
            self.assertIn("Designed &amp; Developed by Vesper Chen", page)

    @unittest.skipUnless(HAVE_CURL, "curl required")
    def test_table_output(self):
        p = self.run_cli("--clients", "curl", "--no-color")
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        out = p.stdout.decode()
        self.assertIn("Proxy environment variables", out)
        self.assertIn("NO_PROXY rules", out)
        self.assertIn("Universal config", out)
        self.assertNotIn("\033[", out)


class CliValidationTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "proxyenv_matrix.py"), *args],
                              cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)

    def test_unknown_client_id_is_an_error(self):
        p = self.run_cli("--clients", "no-such-client", "--no-color")
        self.assertEqual(p.returncode, 2)
        err = p.stderr.decode()
        self.assertIn("unknown client id(s): no-such-client", err)
        self.assertIn("valid client ids:", err)
        self.assertIn("curl", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(p.stdout.decode().strip(), "")

    def test_unknown_client_id_mixed_with_known_is_an_error(self):
        p = self.run_cli("--clients", "curl,bogus", "--list-clients")
        self.assertEqual(p.returncode, 2)
        self.assertIn("bogus", p.stderr.decode())

    def test_html_missing_parent_directory_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "does-not-exist", "report.html")
            p = self.run_cli("--clients", "curl", "--html", target, "--no-color")
            self.assertEqual(p.returncode, 2)
            err = p.stderr.decode()
            self.assertIn("cannot write HTML report", err)
            self.assertIn(target, err)
            self.assertNotIn("Traceback", err)
            self.assertEqual(len([l for l in err.splitlines() if l.strip()]), 1)
            self.assertFalse(os.path.exists(target))


if __name__ == "__main__":
    unittest.main()
