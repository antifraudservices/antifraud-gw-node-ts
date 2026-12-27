# Flow contract:
# 1. An accounting worker connects to one configured ERPNext origin and reads its private PDF.
# 2. Writes use that worker's credential and accept only the approved draft and attachment routes.
# 3. Redirects and off-scope paths disclose neither the credential nor the document to another origin.
# 4. Oversized or malformed ERP responses do not become successful draft or file readback.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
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

    def start_server(self, observed, respond):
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
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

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
