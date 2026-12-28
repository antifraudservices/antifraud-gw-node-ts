"""Origin-bound HTTP client for the ERPNext accounting destination example."""
import json
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener


_RESOURCES = ("/api/resource/Purchase%20Invoice", "/api/resource/File")
_PRIVATE_PREFIX = "/private/files/"
_COLLISIONS = {"UniqueValidationError", "DuplicateEntryError"}
_CONTROL = re.compile(r"[\x00-\x20\x7f]")
_PATH_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_segment(value):
    return (bool(value) and value not in {".", ".."}
            and not any(mark in value for mark in ("/", "\\", "%", "?", "#"))
            and not _PATH_CONTROL.search(value))


class ErpNextAccountingTransport:
    def __init__(self, origin, credential, *, ca_file=None, allow_loopback_http=False, timeout=20,
                 max_json_bytes=1024 * 1024, max_pdf_bytes=8 * 1024 * 1024):
        if _CONTROL.search(origin) or any(mark in origin for mark in ("\\", "?", "#")):
            raise ValueError("Configure one ERPNext origin.")
        parsed = urlsplit(origin)
        loopback = allow_loopback_http and parsed.hostname in {"127.0.0.1", "::1"}
        if (not parsed.hostname or parsed.username is not None or parsed.path not in {"", "/"}
                or parsed.port == 0 or (parsed.scheme != "https" and not (parsed.scheme == "http" and loopback))):
            raise ValueError("A configured HTTPS ERPNext origin is required.")
        if not re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z0-9_-]+", credential):
            raise ValueError("Configure a dedicated ERPNext API key and secret.")
        if timeout <= 0 or max_json_bytes <= 0 or max_pdf_bytes <= 0:
            raise ValueError("ERPNext transport limits must be positive.")
        self._origin = origin.rstrip("/")
        self._authorization = "token " + credential
        self._timeout = timeout
        self._max_json_bytes = max_json_bytes
        self._max_pdf_bytes = max_pdf_bytes
        handlers = [ProxyHandler({}), _NoRedirect()]
        if parsed.scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            context.minimum_version = max(context.minimum_version, ssl.TLSVersion.TLSv1_2)
            handlers.append(HTTPSHandler(context=context))
        elif ca_file is not None:
            raise ValueError("An ERPNext certificate authority requires HTTPS.")
        self._opener = build_opener(*handlers)

    def request(self, path, method="GET", payload=None):
        resource_path, _, query = path.partition("?")
        admitted = resource_path in _RESOURCES or any(
            resource_path.startswith(resource + "/")
            and _safe_segment(unquote(resource_path[len(resource) + 1:]))
            for resource in _RESOURCES
        )
        if (_CONTROL.search(path) or "#" in path or "\\" in path
                or not admitted or method not in {"GET", "POST"}
                or (method == "GET" and payload is not None)
                or (method == "POST" and (resource_path not in _RESOURCES or query or not isinstance(payload, dict)))):
            raise ValueError("ERPNext request is outside the accounting destination routes.")

        body = None if payload is None else json.dumps(payload, allow_nan=False).encode("utf-8")
        status, raw = self._exchange(path, method, "application/json", body, self._max_json_bytes)
        try:
            document = json.loads(raw)
        except (ValueError, UnicodeError):
            document = None
        if 200 <= status < 300:
            if not isinstance(document, dict):
                raise RuntimeError("ERPNext returned invalid JSON.")
            return status, document
        # The destination only needs the collision category to recover a concurrent write.
        category = document.get("exc_type") if isinstance(document, dict) else None
        return status, {"exc_type": category} if isinstance(category, str) and category in _COLLISIONS else {}

    def read_private(self, path):
        if not isinstance(path, str) or not path.startswith(_PRIVATE_PREFIX):
            raise ValueError("An ERPNext private attachment path is required.")
        filename = path[len(_PRIVATE_PREFIX):]
        if not _safe_segment(filename):
            raise ValueError("An ERPNext private attachment filename is required.")
        status, raw = self._exchange(_PRIVATE_PREFIX + quote(filename, safe=""), "GET",
                                     "application/pdf, application/xml, text/xml, application/octet-stream",
                                     None, self._max_pdf_bytes, read_error_body=False)
        if status != 200:
            raise RuntimeError(f"ERPNext refused private attachment readback ({status}).")
        return raw

    def _exchange(self, path, method, accept, body, limit, *, read_error_body=True):
        headers = {"Accept": accept, "Authorization": self._authorization}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self._origin + path, data=body, headers=headers, method=method)
        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except HTTPError as error:
                response = error
            with response:
                status = response.getcode()
                if 300 <= status < 400:
                    raise RuntimeError("ERPNext redirected the accounting request.")
                if not read_error_body and status != 200:
                    return status, b""
                raw = response.read(limit + 1)
        except (URLError, OSError):
            raise RuntimeError("ERPNext could not complete the accounting request.") from None
        if len(raw) > limit:
            raise RuntimeError("ERPNext exceeded the accounting response byte limit.")
        return status, raw
