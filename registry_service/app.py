"""Service registry. Run one process per registry: python -m registry_service.app

Environment: REGISTRY_NAME, REGISTRY_TOKEN (required), PORT, HOST, LEASE_TTL, SWEEP_INTERVAL.

Publish/subscribe: every change to the inventory (registered, deregistered, expired) is published on an event bus.
Consumers subscribe with GET /v1/events, a server-sent event stream that starts with a snapshot of the catalog.
"""
import hmac
import json
import os
import queue
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from contracts import validate

MAX_BODY = 64 * 1024
HEARTBEAT_SECONDS = 15  # keeps idle streams open through proxies and lets clients detect a dead registry


class EventBus:
    """Fan-out of inventory changes to every subscriber. A subscriber that stops reading is dropped, never waited on."""

    def __init__(self, backlog=256):
        self.lock = threading.Lock()
        self.subscribers = set()
        self.backlog = backlog
        self.seq = 0

    def subscribe(self):
        q = queue.Queue(self.backlog)
        with self.lock:
            self.subscribers.add(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            self.subscribers.discard(q)

    def close_all(self):
        """Ends every open stream, as a crash would; clients reconnect (and fail over) on their own."""
        with self.lock:
            subs, self.subscribers = self.subscribers, set()
        for q in subs:
            self._close(q)

    def publish(self, kind, data):
        with self.lock:
            self.seq += 1
            event = (self.seq, kind, data)
            for q in list(self.subscribers):
                try:
                    q.put_nowait(event)
                except queue.Full:
                    self.subscribers.discard(q)
                    self._close(q)

    @staticmethod
    def _close(q):
        """Replaces a lagging subscriber's backlog with a close marker, without ever blocking the publisher.
        The client reconnects and starts again from a fresh snapshot, so the dropped events are not lost to it."""
        try:
            while True:
                q.get_nowait()
        except queue.Empty:
            pass
        q.put_nowait(None)


class Inventory:
    """In-memory lease store. Expired records are hidden at once and deleted by the sweeper."""

    def __init__(self, ttl, clock=time.monotonic, events=None):
        self.ttl, self.clock = ttl, clock
        self.lock = threading.Lock()
        self.records = {}
        self.events = events or EventBus()

    def register(self, meta):
        with self.lock:
            self.records[meta["id"]] = {"meta": meta, "expires": self.clock() + self.ttl}
        self.events.publish("registered", meta)

    def renew(self, sid):
        with self.lock:
            rec = self.records.get(sid)
            if rec is None or rec["expires"] <= self.clock():
                lapsed = self.records.pop(sid, None) is not None
                ok = False
            else:
                rec["expires"] = self.clock() + self.ttl
                ok = lapsed = True
        if not ok and lapsed:
            self.events.publish("expired", {"id": sid})
        return ok

    def remove(self, sid):
        with self.lock:
            gone = self.records.pop(sid, None) is not None
        if gone:
            self.events.publish("deregistered", {"id": sid})
        return gone

    def _live(self):
        now = self.clock()
        return [r["meta"] for r in self.records.values() if r["expires"] > now]

    def search(self, query=""):
        q = query.strip().lower()
        with self.lock:
            live = self._live()
        if q:
            live = [m for m in live if q in " ".join([m["id"], m["name"], m["description"], *m["capabilities"]]).lower()]
        return sorted(live, key=lambda m: m["id"])

    def get(self, sid):
        with self.lock:
            return next((m for m in self._live() if m["id"] == sid), None)

    def sweep(self):
        now = self.clock()
        with self.lock:
            dead = [k for k, r in self.records.items() if r["expires"] <= now]
            for k in dead:
                del self.records[k]
        for k in dead:
            self.events.publish("expired", {"id": k})
        return dead


def make_handler(name, token, inv, stop=None):
    outage = {"down": False, "since": time.time()}  # demo control: a simulated outage rejects every request

    class Handler(BaseHTTPRequestHandler):
        server_version = "RepositoryAuditorRegistry"
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def _send(self, code, body=None):
            data = json.dumps(body if body is not None else {}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self):
            given = self.headers.get("X-Registration-Token", "")
            if hmac.compare_digest(given.encode(), token.encode()):
                return True
            self._send(401, {"error": "invalid registration token"})
            return False

        def _service_id(self, path):
            parts = [p for p in path.split("/") if p]
            if len(parts) >= 3 and parts[:2] == ["v1", "services"]:
                return unquote(parts[2]), parts[3:]
            return None, []

        def _stream_events(self):
            """Server-sent events: a snapshot, then one event per inventory change, with heartbeats in between."""
            q = inv.events.subscribe()
            self.close_connection = True
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Connection", "close")
                self.end_headers()
                snapshot = json.dumps({"registry": name, "services": inv.search()})
                self.wfile.write(f"retry: 3000\nevent: snapshot\ndata: {snapshot}\n\n".encode())
                self.wfile.flush()
                while not (stop and stop.is_set()):
                    try:
                        event = q.get(timeout=HEARTBEAT_SECONDS)
                    except queue.Empty:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        continue
                    if event is None:
                        return
                    seq, kind, data = event
                    self.wfile.write(f"id: {seq}\nevent: {kind}\ndata: {json.dumps(data)}\n\n".encode())
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass  # subscriber went away
            finally:
                inv.events.unsubscribe(q)

        def _admin(self):
            """GET /admin/state is open; POST /admin/outage {"down": true|false} needs the registration token."""
            path = urlparse(self.path).path
            if self.command == "GET" and path == "/admin/state":
                return self._send(200, {"registry": name, "down": outage["down"], "since": outage["since"], "services": len(inv.search())})
            if self.command == "POST" and path == "/admin/outage":
                raw = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096))
                if not self._authorized():
                    return
                try:
                    down = bool(json.loads(raw or b"{}").get("down"))
                except (ValueError, AttributeError):
                    return self._send(400, {"error": "invalid JSON"})
                if down != outage["down"]:
                    outage.update(down=down, since=time.time())
                    if down:
                        inv.events.close_all()
                return self._send(200, {"registry": name, "down": outage["down"]})
            self._send(404, {"error": "not found"})

        def _rejected(self):
            if not outage["down"]:
                return False
            self.close_connection = True
            self._send(503, {"error": f"registry {name} is down (demo control)"})
            return True

        def do_GET(self):
            url = urlparse(self.path)
            if url.path.startswith("/admin/"):
                return self._admin()
            if self._rejected():
                return
            if url.path == "/v1/events":
                return self._stream_events()
            if url.path == "/health":
                return self._send(200, {"status": "ok", "registry": name})
            if url.path == "/v1/services":
                q = parse_qs(url.query).get("q", [""])[0]
                return self._send(200, {"registry": name, "services": inv.search(q)})
            sid, rest = self._service_id(url.path)
            if sid and not rest:
                meta = inv.get(sid)
                return self._send(200, meta) if meta else self._send(404, {"error": "unknown service"})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if urlparse(self.path).path.startswith("/admin/"):
                return self._admin()
            if self._rejected():
                return
            if urlparse(self.path).path != "/v1/services":
                return self._send(404, {"error": "not found"})
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self.close_connection = True
                return self._send(413, {"error": "registration too large"})
            raw = self.rfile.read(length)
            if not self._authorized():
                return
            try:
                meta = json.loads(raw)
            except ValueError:
                return self._send(400, {"error": "invalid JSON"})
            errors = validate(meta, "service_metadata")
            if errors:
                return self._send(400, {"error": "contract violation", "details": errors})
            inv.register(meta)
            self._send(201, {"id": meta["id"], "leaseSeconds": inv.ttl})

        def do_PUT(self):
            if self._rejected():
                return
            sid, rest = self._service_id(urlparse(self.path).path)
            if not sid or rest != ["lease"]:
                return self._send(404, {"error": "not found"})
            if not self._authorized():
                return
            if inv.renew(sid):
                return self._send(200, {"id": sid, "leaseSeconds": inv.ttl})
            self._send(404, {"error": "unknown lease"})

        def do_DELETE(self):
            if self._rejected():
                return
            sid, rest = self._service_id(urlparse(self.path).path)
            if not sid or rest:
                return self._send(404, {"error": "not found"})
            if not self._authorized():
                return
            self._send(200 if inv.remove(sid) else 404, {"id": sid})

    return Handler


def build(name, token, host, port, ttl, sweep_interval):
    inv = Inventory(ttl)
    stop = threading.Event()
    server = ThreadingHTTPServer((host, port), make_handler(name, token, inv, stop))
    server.daemon_threads = True

    def sweeper():
        while not stop.wait(sweep_interval):
            inv.sweep()

    threading.Thread(target=sweeper, daemon=True).start()
    return server, inv, stop


def main():
    token = os.environ.get("REGISTRY_TOKEN")
    if not token:
        sys.exit("REGISTRY_TOKEN must be set")
    name = os.environ.get("REGISTRY_NAME", "A")
    server, _, stop = build(name, token, os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8701")),
                            float(os.environ.get("LEASE_TTL", "15")), float(os.environ.get("SWEEP_INTERVAL", "2")))

    def shutdown(*_):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"registry {name} listening on {server.server_address}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
