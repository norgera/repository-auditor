"""Publish/subscribe: the registry publishes inventory changes on GET /v1/events (server-sent events)."""
import json
import os
import sys
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from registry_service.app import EventBus, Inventory, build  # noqa: E402

META = {"id": "s9", "name": "Nine", "description": "d", "capabilities": ["cap"], "url": "http://127.0.0.1:1", "version": "1",
        "tool": None, "accepts": ["*"], "inputMode": "files", "maxBytes": 10}


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


class Bus(unittest.TestCase):
    def test_inventory_publishes_each_change_once(self):
        c, bus = Clock(), EventBus()
        q = bus.subscribe()
        inv = Inventory(15, c, bus)
        inv.register(META)
        inv.renew("s9")  # renewals are not changes
        inv.remove("s9")
        inv.remove("s9")  # nothing left to remove: no event
        inv.register(META)
        c.now = 100
        inv.sweep()
        kinds = [q.get_nowait()[1] for _ in range(q.qsize())]
        self.assertEqual(kinds, ["registered", "deregistered", "registered", "expired"])

    def test_renew_after_expiry_publishes_expired(self):
        c, bus = Clock(), EventBus()
        q = bus.subscribe()
        inv = Inventory(15, c, bus)
        inv.register(META)
        c.now = 20
        self.assertFalse(inv.renew("s9"))
        self.assertEqual([q.get_nowait()[1] for _ in range(q.qsize())], ["registered", "expired"])

    def test_slow_subscriber_is_dropped_not_waited_on(self):
        bus = EventBus(backlog=2)
        slow, fast = bus.subscribe(), bus.subscribe()
        for i in range(3):
            bus.publish("registered", {"id": str(i)})
            fast.get_nowait()
        self.assertNotIn(slow, bus.subscribers)
        self.assertIsNone(slow.get_nowait(), "a dropped subscriber is told to close")
        self.assertIn(fast, bus.subscribers)


class Stream(unittest.TestCase):
    def setUp(self):
        self.server, self.inv, self.stop = build("T", "tok", "127.0.0.1", 0, 0.5, 0.1)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.addCleanup(self._close)

    def _close(self):
        self.stop.set()
        self.server.shutdown()
        self.server.server_close()

    def events(self, resp, n, limit=3):
        """Reads n events (kind, data) from an open stream."""
        out, kind, end = [], None, time.monotonic() + limit
        while len(out) < n and time.monotonic() < end:
            line = resp.readline().decode().rstrip("\n")
            if line.startswith("event: "):
                kind = line[7:]
            elif line.startswith("data: "):
                out.append((kind, json.loads(line[6:])))
        return out

    def post(self, body, token="tok", method="POST", path="/v1/services"):
        r = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body else None, method=method,
                                   headers={"X-Registration-Token": token})
        try:
            urllib.request.urlopen(r, timeout=3).close()
        except urllib.error.HTTPError as e:
            e.close()

    def test_snapshot_then_live_changes(self):
        self.inv.register(dict(META, id="s1"))
        with urllib.request.urlopen(self.url + "/v1/events", timeout=5) as resp:
            self.assertEqual(resp.headers["Content-Type"], "text/event-stream")
            kind, snap = self.events(resp, 1)[0]
            self.assertEqual((kind, [s["id"] for s in snap["services"]]), ("snapshot", ["s1"]))
            start = time.monotonic()
            self.post(META)
            self.assertEqual(self.events(resp, 1)[0], ("registered", META))
            self.assertLess(time.monotonic() - start, 1.0, "change is pushed, not polled")
            self.post(None, method="DELETE", path="/v1/services/s9")
            self.assertEqual(self.events(resp, 1)[0], ("deregistered", {"id": "s9"}))
            # s1 was never renewed: its 0.5 s lease lapses and the sweeper publishes the expiry
            self.assertEqual(self.events(resp, 1)[0], ("expired", {"id": "s1"}))

    def test_rejected_registration_publishes_nothing(self):
        with urllib.request.urlopen(self.url + "/v1/events", timeout=5) as resp:
            self.events(resp, 1)
            self.post(META, token="wrong")
            self.post(dict(META, id="ok"))
            self.assertEqual(self.events(resp, 1)[0][1]["id"], "ok")


if __name__ == "__main__":
    unittest.main()
