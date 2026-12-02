"""Demo controls: a simulated registry outage, and a scanner that can be stopped, crashed and started again."""
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from registry_service.app import build  # noqa: E402
from scanner_kit.agent import RegistrationAgent  # noqa: E402
from scanner_kit.server import Control, make_handler, metadata  # noqa: E402
from scanners import ADAPTERS  # noqa: E402


def call(url, method="GET", body=None, token="tok"):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method,
                               headers={"X-Registration-Token": token})
    try:
        with urllib.request.urlopen(r, timeout=3) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, None


def wait(cond, limit=4):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class Demo(unittest.TestCase):
    def setUp(self):
        self.reg, self.inv, self.stop = build("A", "tok", "127.0.0.1", 0, 0.6, 0.05)
        threading.Thread(target=self.reg.serve_forever, daemon=True).start()
        self.r = f"http://127.0.0.1:{self.reg.server_address[1]}"
        adapter = ADAPTERS["s6"]()
        self.agent = RegistrationAgent(None, [self.r], "tok", renew_interval=0.1, retry_interval=0.1, timeout=1)
        self.control = Control(self.agent)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(adapter, None, None, 5, self.control, "tok"))
        self.s = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.agent.meta = metadata(adapter, self.s)
        self.srv.RequestHandlerClass.meta = self.agent.meta
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.agent.start()
        self.addCleanup(self._close)

    def _close(self):
        self.agent.stopping.set()
        for srv in (self.srv, self.reg):
            srv.shutdown()
            srv.server_close()
        self.stop.set()

    def listed(self):
        code, body = call(self.r + "/v1/services")
        return code == 200 and [s["id"] for s in body["services"]] == ["s6"]

    def test_stop_deregisters_at_once_and_start_returns(self):
        self.assertTrue(wait(self.listed))
        self.assertEqual(call(self.s + "/admin/stop", "POST", {}, token="wrong")[0], 401)
        self.assertEqual(call(self.s + "/admin/stop", "POST", {})[1]["state"], "stopped")
        self.assertFalse(self.listed(), "a clean stop deregisters immediately")
        self.assertEqual(call(self.s + "/health")[0], 503)
        self.assertEqual(call(self.s + "/admin/state")[1]["state"], "stopped")
        call(self.s + "/admin/start", "POST", {})
        self.assertTrue(wait(self.listed), "started again: registers at once")
        self.assertEqual(call(self.s + "/health")[0], 200)

    def test_crash_is_removed_only_when_the_lease_lapses(self):
        self.assertTrue(wait(self.listed))
        t0 = time.monotonic()
        call(self.s + "/admin/crash", "POST", {})
        self.assertTrue(self.listed(), "a crash does not deregister")
        self.assertTrue(wait(lambda: not self.listed()))
        self.assertGreaterEqual(time.monotonic() - t0, 0.4, "removed by lease expiry (TTL 0.6 s), not at once")

    def test_registry_outage(self):
        self.assertTrue(wait(self.listed))
        self.assertEqual(call(self.r + "/admin/outage", "POST", {"down": True}, token="wrong")[0], 401)
        stream = urllib.request.urlopen(self.r + "/v1/events", timeout=3)
        stream.readline()
        self.assertEqual(call(self.r + "/admin/outage", "POST", {"down": True})[1]["down"], True)
        for path in ("/health", "/v1/services", "/v1/events"):
            self.assertEqual(call(self.r + path)[0], 503, path)
        self.assertTrue(call(self.r + "/admin/state")[1]["down"], "state stays visible during the outage")
        self.assertTrue(wait(lambda: stream.read() is not None), "open event streams are closed")
        call(self.r + "/admin/outage", "POST", {"down": False})
        self.assertTrue(wait(self.listed, 3), "scanners re-register when the registry is back")


if __name__ == "__main__":
    unittest.main()
