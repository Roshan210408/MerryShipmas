"""Tiny stdlib HTTP client. Tests swap it for a fake with the same three methods."""
import json
import urllib.error
import urllib.request

UA = "DepShield/1.0 (dependency audit agent)"


class HttpError(Exception):
    """status 0 = network failure/timeout; otherwise the HTTP status code."""

    def __init__(self, status: int, message: str = ""):
        super().__init__(message or f"HTTP {status}")
        self.status = status


class Http:
    def _open(self, req, timeout):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            raise HttpError(e.code, str(e)) from None
        except (urllib.error.URLError, OSError) as e:  # includes timeouts
            raise HttpError(0, str(e)) from None

    def get_text(self, url, headers=None, timeout=6):
        h = {"User-Agent": UA, **(headers or {})}
        return self._open(urllib.request.Request(url, headers=h), timeout).decode("utf-8", "replace")

    def get_json(self, url, headers=None, timeout=6):
        return json.loads(self.get_text(url, headers, timeout))

    def post_json(self, url, body, timeout=8, headers=None):
        h = {"User-Agent": UA, "Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=h, method="POST")
        return json.loads(self._open(req, timeout).decode("utf-8", "replace"))
