import json
import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


BACKEND_API_URL = os.getenv("BACKEND_API_URL", "http://127.0.0.1:8000").rstrip("/")
MAX_REQUEST_BYTES = int(os.getenv("PROXY_MAX_REQUEST_BYTES", str(1024 * 1024)))
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def build_proxy_headers(incoming_headers, backend_api_key=""):
    """Strip hop-by-hop headers and inject server-side API key if configured."""
    headers = {
        key: value
        for key, value in incoming_headers.items()
        if key.lower() not in HOP_BY_HOP_HEADERS
        and key.lower() not in {"host", "content-length"}
    }
    has_api_key = any(key.lower() == "x-api-key" for key in headers)
    if backend_api_key and not has_api_key:
        headers["X-API-Key"] = backend_api_key
    return headers


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=os.path.join(os.path.dirname(__file__), "dist"), **kwargs)

    def end_headers(self):
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        super().end_headers()

    def do_GET(self):
        if self._is_api_request():
            self._proxy_api_request()
            return
        if self._static_file_exists():
            super().do_GET()
            return
        self.path = "/index.html"
        super().do_GET()

    def do_POST(self):
        if self._is_api_request():
            self._proxy_api_request()
            return
        self._send_json_error(404, "Not found")

    def do_PUT(self):
        if self._is_api_request():
            self._proxy_api_request()
            return
        self._send_json_error(404, "Not found")

    def _is_api_request(self):
        path = urlsplit(self.path).path
        return path == "/api" or path.startswith("/api/")

    def _static_file_exists(self):
        static_dir = os.path.join(os.path.dirname(__file__), "dist")
        requested = urlsplit(self.path).path.lstrip("/")
        candidate = os.path.realpath(os.path.join(static_dir, requested))
        static_root = os.path.realpath(static_dir)
        return candidate.startswith(static_root + os.sep) and os.path.isfile(candidate)

    def _send_json_error(self, status, detail):
        body = json.dumps({"detail": detail}).encode("utf-8")
        self._send_upstream_response(status, {"Content-Type": "application/json"}, body)

    def _proxy_api_request(self):
        parsed = urlsplit(self.path)
        api_path = parsed.path[4:] or "/"
        target_url = f"{BACKEND_API_URL}{api_path}"
        if parsed.query:
            target_url = f"{target_url}?{parsed.query}"

        raw_length = self.headers.get("Content-Length", "0").strip()
        try:
            content_length = int(raw_length) if raw_length else 0
        except ValueError:
            self._send_json_error(400, "Invalid Content-Length header")
            return
        if content_length < 0:
            self._send_json_error(400, "Invalid Content-Length header")
            return
        if content_length > MAX_REQUEST_BYTES:
            self._send_json_error(413, "Request body exceeds proxy size limit")
            return

        body = self.rfile.read(content_length) if content_length else None
        backend_api_key = os.getenv("BACKEND_API_KEY", "").strip()
        headers = build_proxy_headers(self.headers, backend_api_key=backend_api_key)
        request = Request(target_url, data=body, headers=headers, method=self.command)

        try:
            with urlopen(request, timeout=190) as response:
                self._send_upstream_response(response.status, response.headers, response.read())
        except HTTPError as response:
            self._send_upstream_response(response.code, response.headers, response.read())
        except (URLError, TimeoutError):
            self._send_json_error(502, "Backend API unavailable")

    def _send_upstream_response(self, status, headers, body):
        self.send_response(status)
        for key, value in headers.items():
            if key.lower() not in HOP_BY_HOP_HEADERS and key.lower() not in {
                "content-length",
                "content-encoding",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
            }:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format_string, *args):
        super().log_message(format_string, *args)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 3000), DashboardHandler)
    print(f"Dashboard serving on 0.0.0.0:3000; API proxy target: {BACKEND_API_URL}")
    server.serve_forever()
