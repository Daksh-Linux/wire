"""Check transfers between two independent sessions using temporary local data."""
import http.client
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from unittest.mock import patch

import server


class TransferTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        overrides = patch.multiple(
            server, USERS_FILE=str(Path(work.name, "users.json")),
            USERS_ROOT=str(Path(work.name, "users")), SESSIONS={},
            PUSH_AVAILABLE=False, SIGNUPS={},
        )
        overrides.start()
        self.addCleanup(overrides.stop)
        self.http = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.addCleanup(self.http.server_close)
        worker = threading.Thread(target=self.http.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        self.addCleanup(self.http.shutdown)

    def call(self, route, data=None, cookie=None, status=200, headers=None):
        client = http.client.HTTPConnection(*self.http.server_address, timeout=10)
        try:
            extra = dict(headers or {})
            if cookie:
                extra["Cookie"] = cookie
            if isinstance(data, dict):
                extra["Content-Type"] = "application/json"
                data = json.dumps(data).encode()
            client.request("GET" if data is None else "POST", route, body=data, headers=extra)
            response = client.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, route)
            content = response.getheader("Content-Type", "")
            saved = response.getheader("Set-Cookie", "").split(";", 1)[0]
            return (json.loads(raw) if "application/json" in content else raw), saved
        finally:
            client.close()

    def test_send_between_sessions(self):
        credentials = {"username": "demo_user", "password": secrets.token_hex(16)}
        _, left = self.call("/api/auth/signup", credentials)
        _, right = self.call("/api/auth/login", credentials)
        self.assertTrue(left and right)
        self.assertNotEqual(left, right)
        sender, _ = self.call("/api/devices", {"name": "Desk", "kind": "desktop"}, left, 201)
        target, _ = self.call("/api/devices", {"name": "Phone", "kind": "phone"}, right, 201)
        sent = b"Sample transfer\n" + bytes(range(256))
        transfer, _ = self.call("/api/transfers", sent, left, 201, {
            "Content-Type": "application/octet-stream",
            "X-Device-Id": sender["id"],
            "X-To-Device-Id": target["id"],
            "X-Filename": "sample.bin",
        })
        inbox, _ = self.call("/api/transfers?device_id=" + target["id"], cookie=right)
        self.assertIn(transfer["id"], [row["id"] for row in inbox])
        route = "/api/transfers/" + transfer["id"] + "/download"
        received, _ = self.call(route, cookie=right)
        self.assertEqual(received, sent)
        self.call(route, status=401)


if __name__ == "__main__":
    unittest.main()
