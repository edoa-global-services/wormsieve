"""Local registry mirror on 127.0.0.1: filters versions and checks archives before npm gets them."""

import datetime as dt
import json
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from wormsieve.core.models import Finding
from wormsieve.core.parsing import ParseError, as_dict, as_str, load_json
from wormsieve.guard import registry, semver
from wormsieve.guard.policy import Policy
from wormsieve.intel.feed import Feed


class Gate:
    """The decisions of the mirror, independent of HTTP."""

    def __init__(
        self,
        feed: Feed,
        policy: Policy,
        *,
        enforce: bool,
        fetch: registry.Fetch,
        upstream: str = registry.NPM_REGISTRY,
        now: dt.datetime | None = None,
    ) -> None:
        self.feed, self.policy, self.enforce, self.fetch = feed, policy, enforce, fetch
        self.upstream = upstream.rstrip("/")
        self.now = now or dt.datetime.now(dt.UTC)
        self.base = ""
        self.journal: dict[str, list[Finding]] = {}
        self.errors: list[str] = []
        self._cache: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def packument(self, name: str) -> dict[str, Any]:
        with self._lock:
            cached = self._cache.get(name)
        if cached is None:
            url = f"{self.upstream}/{urllib.parse.quote(name, safe='@')}"
            cached = as_dict(load_json(self.fetch(url).decode("utf-8", "replace")))
            if not as_dict(cached.get("versions")):
                raise ParseError("réponse du registre sans versions")
            with self._lock:
                self._cache[name] = cached
        return cached

    def _record(self, key: str, findings: list[Finding]) -> None:
        if findings:
            with self._lock:
                known = self.journal.setdefault(key, [])
                known.extend(f for f in findings if f not in known)

    def filtered(self, name: str) -> dict[str, Any]:
        """Metadata served to npm. In enforce mode, refused versions are removed."""
        document = self.packument(name)
        kept: dict[str, Any] = {}
        for version, raw in as_dict(document.get("versions")).items():
            findings = registry.evaluate(name, version, document, self.feed, self.policy, self.now)
            if self.enforce and registry.blocks(findings):
                continue
            manifest = dict(as_dict(raw))
            dist = dict(as_dict(manifest.get("dist")))
            url = as_str(dist.get("tarball"))
            if url.startswith(self.upstream + "/"):
                dist["tarball"] = self.base + url[len(self.upstream) :]
            elif self.enforce:
                continue  # an archive hosted elsewhere would escape the checks
            manifest["dist"] = dist
            kept[version] = manifest
        tags = {t: v for t, v in as_dict(document.get("dist-tags")).items() if v in kept}
        latest = as_str(as_dict(document.get("dist-tags")).get("latest"))
        if self.enforce and latest and latest not in kept:  # say why the newest version is not offered
            self._record(
                f"{name}@{latest}",
                registry.evaluate(name, latest, document, self.feed, self.policy, self.now),
            )
        if "latest" not in tags:
            fallback = _previous_stable(kept, latest)
            if fallback:
                tags["latest"] = fallback
        return {**document, "versions": kept, "dist-tags": tags}

    def tarball(self, name: str, filename: str) -> tuple[int, bytes]:
        document = self.packument(name)
        suffix = f"/-/{filename}"
        for version, raw in as_dict(document.get("versions")).items():
            url = as_str(as_dict(as_dict(raw).get("dist")).get("tarball"))
            if url.startswith(self.upstream + "/") and url.endswith(suffix):
                findings = registry.evaluate(name, version, document, self.feed, self.policy, self.now)
                data = b""
                if not (self.enforce and registry.blocks(findings)):
                    data = self.fetch(url)
                    findings += registry.inspect_tarball(
                        name, version, data, self.feed, self.policy, self.now
                    )
                self._record(f"{name}@{version}", findings)
                return (403, b"") if self.enforce and registry.blocks(findings) else (200, data)
        return 404, b""

    def respond(self, path: str) -> tuple[int, str, bytes]:
        route = urllib.parse.unquote(path.split("?", 1)[0]).strip("/")
        try:
            if "/-/" in route:
                name, filename = route.split("/-/", 1)
                if not _valid_name(name) or "/" in filename:
                    return 404, "text/plain", b""
                status, data = self.tarball(name, filename)
                return status, "application/octet-stream", data
            if not _valid_name(route):
                return 404, "text/plain", b""
            return 200, "application/json", json.dumps(self.filtered(route)).encode()
        except (OSError, ParseError) as error:  # fail closed
            with self._lock:
                self.errors.append(f"{route} : {type(error).__name__}")
            return 502, "text/plain", b""


def _valid_name(name: str) -> bool:
    parts = name.split("/")
    if name.startswith("@"):
        return len(parts) == 2 and all(p not in ("", ".", "..") for p in parts)
    return len(parts) == 1 and name not in ("", ".", "..", "-")


def _previous_stable(kept: dict[str, Any], latest: str) -> str:
    ceiling = semver.parse(latest)
    candidates = [
        (parsed[:3], version)
        for version in kept
        if (parsed := semver.parse(version))
        and not parsed[3]
        and (ceiling is None or parsed[:3] <= ceiling[:3])
    ]
    return max(candidates)[1] if candidates else ""


def _send(handler: BaseHTTPRequestHandler, body: bytes) -> None:
    """Write in blocks and, before closing, wait for the client to close first.

    Observed on Windows: a single large write followed by an immediate close truncated the
    end of the response on the loopback interface.
    """
    for start in range(0, len(body), 16 * 1024):
        handler.wfile.write(body[start : start + 16 * 1024])
    handler.wfile.flush()
    if handler.close_connection:
        try:
            handler.connection.settimeout(10)
            handler.connection.recv(1)
        except OSError:
            pass


class _Server(ThreadingHTTPServer):
    def __init__(self, handler: type[BaseHTTPRequestHandler], errors: list[str]) -> None:
        super().__init__(("127.0.0.1", 0), handler)
        self.errors = errors

    def handle_error(self, request: Any, client_address: Any) -> None:
        error = sys.exc_info()[1]
        if not isinstance(error, (ConnectionError, TimeoutError)):  # npm dropping idle links is normal
            self.errors.append(f"miroir : {type(error).__name__}")


class Mirror:
    """Context manager running the gate on a random local port, behind a random path."""

    def __init__(self, gate: Gate) -> None:
        self.gate = gate
        token = secrets.token_urlsafe(16)

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 120

            def do_GET(self) -> None:  # noqa: N802 - name imposed by the standard library
                prefix = f"/{token}/"
                if not self.path.startswith(prefix):
                    self.send_error(404)
                    return
                status, kind, body = gate.respond(self.path[len(prefix) :])
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                _send(self, body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self.server = _Server(Handler, gate.errors)
        gate.base = f"http://127.0.0.1:{self.server.server_address[1]}/{token}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "Mirror":
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()
