# Flow contract:
# 1. An accounting worker connects to one configured ERPNext origin and reads its private PDF.
# 2. Writes use that worker's credential and accept only the approved draft and attachment routes.
# 3. Redirects and off-scope paths disclose neither the credential nor the document to another origin.
# 4. Oversized or malformed ERP responses do not become successful draft or file readback.
# 5. The ERP token reaches a TLS endpoint only when its certificate and host match the installed trust policy.
# 6. Checkout preflight uses the same origin-bound worker to read both destination resources using the same import fields and emits only readiness.
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import parse_qs, urlsplit
import unittest

from gudi_erpnext_transport import ErpNextAccountingTransport


class AccountingTransportTest(unittest.TestCase):
    def setUp(self):
        self.observed = []
        self.other_observed = []
        self.other_origin = self.start_server(self.other_observed, lambda method, path: (200, {}, b"{}"))
        self.origin = self.start_server(self.observed, self.respond)
        self.transport = ErpNextAccountingTransport(
            self.origin, "accountant-key:synthetic-secret", allow_loopback_http=True,
            max_json_bytes=256, max_pdf_bytes=128,
        )

    def start_server(self, observed, respond, context=None):
        class Handler(BaseHTTPRequestHandler):
            def handle_request(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                observed.append((self.command, self.path, self.headers.get("Authorization"), body))
                status, headers, value = respond(self.command, self.path)
                self.send_response(status)
                for name, field in headers.items():
                    self.send_header(name, field)
                self.end_headers()
                self.wfile.write(value)

            do_GET = handle_request
            do_POST = handle_request

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        scheme = "https" if context else "http"
        return f"{scheme}://127.0.0.1:{server.server_port}"

    def respond(self, method, path):
        if "redirect" in path:
            return 307, {"Location": self.other_origin + "/private/files/leak.pdf"}, b""
        if "oversized" in path:
            return 200, {}, b"x" * 300
        if "invalid" in path:
            return 200, {}, b"invalid"
        if "diagnostic" in path:
            return 403, {}, b'{"exception":"private server details"}'
        if "collision" in path:
            return 409, {}, b'{"exc_type":"DuplicateEntryError","exception":"private server details"}'
        if path.startswith("/private/files/"):
            return 200, {"Content-Type": "application/pdf"}, b"%PDF-exact"
        return (201 if method == "POST" else 200), {"Content-Type": "application/json"}, b'{"data":{}}'

    def test_authenticates_json_routes_and_private_readback(self):
        self.assertEqual(self.transport.request("/api/resource/Purchase%20Invoice?fields=%5B%5D"), (200, {"data": {}}))
        self.assertEqual(self.transport.request("/api/resource/File", "POST", {"is_private": 1}), (201, {"data": {}}))
        self.assertEqual(self.transport.read_private("/private/files/exact.pdf"), b"%PDF-exact")
        self.assertEqual(len(self.observed), 3)
        self.assertTrue(all(record[2] == "token accountant-key:synthetic-secret" for record in self.observed))

    def test_worker_destination_preflight_uses_only_bounded_accounting_reads(self):
        seen = []
        origin = self.start_server(seen, lambda method, path: (200, {}, b'{"data":[{"name":"private-draft"}]}'))
        result = self.worker_preflight(origin)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"erpnextDestinationReady": True})
        expected = [
            ("/api/resource/Purchase%20Invoice", "custom_gudi_import_key", ["custom_gudi_manifest"]),
            ("/api/resource/File", "custom_gudi_attachment_key", []),
        ]
        self.assertEqual(len(seen), len(expected))
        for (method, path, *_), (resource, key_field, fields) in zip(seen, expected):
            parsed = urlsplit(path)
            query = parse_qs(parsed.query)
            self.assertEqual((method, parsed.path), ("GET", resource))
            self.assertEqual(query["limit_page_length"], ["1"])
            self.assertEqual(json.loads(query["fields"][0]), ["name", key_field, *fields])
            self.assertEqual(list(json.loads(query["filters"][0])), [key_field])
        self.assertTrue(all(credential == "token accountant-key:synthetic-secret" and not body
                            for _, _, credential, body in seen))

    def test_worker_destination_preflight_fails_on_denied_file_read(self):
        def respond(method, path):
            if path.startswith("/api/resource/File?"):
                return 403, {}, b'{"exception":"private server details"}'
            return 200, {}, b'{"data":[]}'

        seen = []
        result = self.worker_preflight(self.start_server(seen, respond))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(seen), 2)
        self.assertEqual((result.stdout, result.stderr), ("", ""))

    def test_worker_destination_preflight_detects_a_missing_import_field(self):
        def respond(method, path):
            query = parse_qs(urlsplit(path).query)
            fields = json.loads(query["fields"][0])
            if "custom_gudi_manifest" in fields:
                return 417, {}, b'{"exception":"unknown field"}'
            return 200, {}, b'{"data":[]}'

        result = self.worker_preflight(self.start_server([], respond))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((result.stdout, result.stderr), ("", ""))

    def worker_preflight(self, origin):
        worker = Path(__file__).with_name("gudi_erpnext_worker.py")
        return subprocess.run(["python3", "-B", worker], input=json.dumps({
            "checkDestination": True, "erpnextOrigin": origin, "credential": "accountant-key:synthetic-secret",
            "allowLoopbackTest": True,
        }) + "\n", text=True, capture_output=True, timeout=8)

    def test_redirect_and_out_of_scope_paths_are_denied(self):
        with self.assertRaisesRegex(RuntimeError, "redirect"):
            self.transport.request("/api/resource/File?redirect", "GET")
        with self.assertRaisesRegex(RuntimeError, "redirect"):
            self.transport.read_private("/private/files/redirect.pdf")
        for path in (self.other_origin + "/api/resource/File", "//127.0.0.1/api/resource/File",
                     "/api/resource/User", "/api/resource/Purchase%20Invoice/%2e%2e",
                     "/api/resource/Purchase%20Invoice/a%2fb", "/api/resource/File#fragment"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.transport.request(path)
        for path in ("/files/a.pdf", "/private/files/../a.pdf", "/private/files/%2Fsecret", "/private/files/.."):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.transport.read_private(path)
        self.assertEqual(len(self.observed), 2)
        self.assertEqual(self.other_observed, [])

    def test_bounds_responses_and_suppresses_server_diagnostics(self):
        with self.assertRaisesRegex(RuntimeError, "limit"):
            self.transport.request("/api/resource/File?oversized")
        with self.assertRaisesRegex(RuntimeError, "limit"):
            self.transport.read_private("/private/files/oversized.pdf")
        with self.assertRaisesRegex(RuntimeError, "JSON"):
            self.transport.request("/api/resource/File?invalid")
        self.assertEqual(self.transport.request("/api/resource/File?diagnostic"), (403, {}))
        self.assertEqual(self.transport.request("/api/resource/File?collision"), (409, {"exc_type": "DuplicateEntryError"}))

    def test_requires_https_outside_explicit_loopback(self):
        for origin in ("http://example.org", "https://user:secret@example.org", "https://example.org/site",
                       "https://example.org?param=1", "https://example.org#fragment"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                ErpNextAccountingTransport(origin, "key:secret", allow_loopback_http=True)
        with self.assertRaises(ValueError):
            ErpNextAccountingTransport(self.origin, "key:secret")

    def test_private_installation_ca_preserves_hostname_verification(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        ca = Path(work.name) / "ca.pem"
        private = Path(work.name) / "server-key.pem"
        certificate = Path(work.name) / "server.pem"
        request = Path(work.name) / "server.csr"
        extensions = Path(work.name) / "server.ext"
        ca_key = Path(work.name) / "ca-key.pem"
        extensions.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                              "keyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=IP:127.0.0.1\n")
        commands = [
            ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ERPNext test CA",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", ca_key, "-out", ca],
            ["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Changed ERPNext hostname",
             "-keyout", private, "-out", request],
            ["x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
             "-days", "1", "-extfile", extensions, "-out", certificate],
        ]
        for command in commands:
            subprocess.run(["openssl", *map(str, command)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(certificate), str(private))
        secure_origin = self.start_server(self.observed, self.respond, context)
        credential = "accountant-key:synthetic-secret"
        trusted = ErpNextAccountingTransport(secure_origin, credential, ca_file=ca)
        self.assertEqual(trusted.request("/api/resource/File", "POST", {"is_private": 1}), (201, {"data": {}}))
        self.assertEqual(trusted.read_private("/private/files/exact.pdf"), b"%PDF-exact")
        untrusted = ErpNextAccountingTransport(secure_origin, credential)
        mismatched = ErpNextAccountingTransport(secure_origin.replace("127.0.0.1", "localhost"), credential, ca_file=ca)
        for invalid in (untrusted, mismatched):
            with self.assertRaisesRegex(RuntimeError, "could not complete"):
                invalid.request("/api/resource/File")
        self.assertEqual(len(self.observed), 2)
        with self.assertRaises(ValueError):
            ErpNextAccountingTransport(self.origin, credential, ca_file=ca, allow_loopback_http=True)
