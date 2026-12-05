#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_io_token.py - loxberry.io with Authmethod "token" (#1211).
Offline: the auth transport and requests.get are replaced by fakes.

    python3 test_io_token.py
"""

from __future__ import annotations

import io as _stdio
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

_HOME = tempfile.mkdtemp(prefix="iotokentest_")
os.environ["LBHOMEDIR"] = _HOME
os.makedirs(os.path.join(_HOME, "config", "system"), exist_ok=True)
os.makedirs(os.path.join(_HOME, "data", "system"), exist_ok=True)

GENERAL_JSON = """{
  "Base": { "Lang": "de", "Version": "4.0.0.15" },
  "Miniserver": {
    "1": {
      "Name": "MS Basic", "Ipaddress": "192.0.2.10",
      "Admin": "loxberry", "Pass": "secret", "Credentials": "loxberry:secret",
      "Admin_raw": "loxberry", "Pass_raw": "secret", "Credentials_raw": "loxberry:secret",
      "Port": 80, "Porthttps": 443, "Preferhttps": 0
    },
    "2": {
      "Name": "MS Token", "Ipaddress": "192.0.2.11",
      "Admin": "loxberry", "Pass": "secret", "Credentials": "loxberry:secret",
      "Admin_raw": "loxberry", "Pass_raw": "secret", "Credentials_raw": "loxberry:secret",
      "Port": 80, "Porthttps": 443, "Preferhttps": 0,
      "Authmethod": "token"
    }
  }
}
"""
with open(os.path.join(_HOME, "config", "system", "general.json"), "w", encoding="utf-8") as _fh:
    _fh.write(GENERAL_JSON)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loxberry import auth, io, system  # noqa: E402

STORE = os.path.join(_HOME, "data", "system", "tokens.json")
KEY = "0123456789abcdef" * 4


class FakeMS:
    def __init__(self):
        self.gettoken = "ok"
        self.cmd = "ok"
        self.calls = []

    def __call__(self, url, **opts):
        self.calls.append(url)
        if url.endswith("/jdev/cfg/api"):
            return (200, '{"LL": {"control": "dev/cfg/api", "value": "{\'snr\': \'AA:BB:CC:00:11:22\', '
                         '\'version\':\'17.3.11.23\'}", "Code": "200"}}', "200 OK")
        if "/jdev/sys/getkey2/" in url:
            return (200, '{"LL":{"control":"dev/sys/getkey2","code":"200","value":{"key":"%s",'
                         '"salt":"41B0A8F1","hashAlg":"SHA256"}}}' % KEY, "200 OK")
        if "/jdev/sys/gettoken/" in url:
            if self.gettoken == "401":
                return (401, "<html>401</html>", "401 Unauthorized")
            return (200, '{"LL":{"control":"dev/sys/gettoken","code":"200","value":{"token":"tokIO",'
                         '"key":"%s","validUntil":999999999,"tokenRights":1924}}}' % KEY, "200 OK")
        if "/dev/sps/io/" in url:
            if self.cmd == "unreachable":
                return (None, None, "Connection refused")
            if self.cmd == "404":
                return (404, "<html>404</html>", "404 Not Found")
            if self.cmd == "403":
                return (403, "<html>403</html>", "403 Forbidden")
            return (200, '<LL control="dev/sps/io/VI1/42" value="42" Code="200"/>', "200 OK")
        return (404, "not found", "404 Not Found")


class FakeResp:
    status_code = 200
    reason = "OK"
    text = '<LL control="dev/sps/io/VI1/7" value="7" Code="200"/>'


class IoTokenTest(unittest.TestCase):
    def setUp(self):
        auth.store_file = STORE
        if os.path.exists(STORE):
            os.remove(STORE)
        auth._cache_clear()
        io._token_fallback_logged.clear()
        self.ms = FakeMS()
        auth.transport = self.ms
        self.lwp = []
        import requests

        self._orig_get = requests.get

        def _get(url, **kw):
            self.lwp.append(url)
            return FakeResp()

        requests.get = _get

    def tearDown(self):
        import requests

        requests.get = self._orig_get
        auth.transport = None

    def test_authmethod_in_get_miniservers(self):
        ms = system.get_miniservers()
        self.assertEqual(ms["1"]["Authmethod"], "basicauth")
        self.assertEqual(ms["2"]["Authmethod"], "token")

    def test_basicauth_unchanged(self):
        v, c, _ = io.mshttp_call(1, "/dev/sps/io/VI1/7")
        self.assertEqual((v, c), ("7", "200"))
        self.assertEqual(self.ms.calls, [])
        self.assertIn("loxberry:secret@192.0.2.10", self.lwp[0])

    def test_token_ok(self):
        v, c, _ = io.mshttp_call(2, "/dev/sps/io/VI1/42")
        self.assertEqual((v, c), ("42", "200"))
        self.assertEqual(self.lwp, [])
        cmd = [u for u in self.ms.calls if "/dev/sps/io/" in u][0]
        self.assertRegex(cmd, r"^http://192\.0\.2\.11:80/dev/sps/io/VI1/42\?autht=[0-9a-f]{64}&user=loxberry$")
        self.assertNotIn("secret", " ".join(self.ms.calls))
        body, info = io.mshttp_call2(2, "/dev/sps/io/VI1/42")
        self.assertIn('value="42"', body)
        self.assertEqual((info["code"], info["error"], info["authmethod"]), (200, 0, "token"))

    def test_404_no_fallback(self):
        self.ms.cmd = "404"
        v, c, _ = io.mshttp_call(2, "/dev/sps/io/X/1")
        self.assertEqual(c, 404)
        self.assertEqual(self.lwp, [])

    def test_unreachable_no_fallback(self):
        self.ms.cmd = "unreachable"
        body, info = io.mshttp_call2(2, "/dev/sps/io/X/1")
        self.assertIsNone(body)
        self.assertEqual(info["error"], 1)
        self.assertEqual(self.lwp, [])

    def test_fallback_on_bad_credentials(self):
        self.ms.gettoken = "401"
        err = _stdio.StringIO()
        with redirect_stderr(err):
            v, c, _ = io.mshttp_call(2, "/dev/sps/io/VI1/7")
            io.mshttp_call(2, "/dev/sps/io/VI1/7")
        self.assertEqual(v, "7")
        self.assertEqual(len(self.lwp), 2)
        self.assertEqual(err.getvalue().count("using Basic Auth"), 1)
        self.assertIn("badcredentials", err.getvalue())

    def test_filesystem_and_stats_use_basicauth(self):
        for cmd in ("/dev/fslist/prog", "/dev/fsget/log/def.log", "dev/fslist/log",
                    "/jdev/fslist/prog", "/stats", "/stats/", "/stats/abc.201301.xml"):
            self.ms.calls.clear()
            self.lwp.clear()
            io.mshttp_call(2, cmd)
            self.assertEqual(self.ms.calls, [], cmd)
            self.assertEqual(len(self.lwp), 1, cmd)
        self.lwp.clear()
        io.mshttp_call(2, "/dev/sps/io/statsVI/1")
        self.assertEqual(self.lwp, [], "statsVI bleibt beim Token")

    def test_403_falls_back(self):
        self.ms.cmd = "403"
        err = _stdio.StringIO()
        with redirect_stderr(err):
            v, c, _ = io.mshttp_call(2, "/dev/sps/io/VI1/7")
            body, info = io.mshttp_call2(2, "/dev/sps/io/VI1/7")
        self.assertEqual(v, "7")
        self.assertEqual(info["authmethod"], "basicauth")
        self.assertEqual(len(self.lwp), 2)
        self.assertEqual(err.getvalue().count("not allowed with the token"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
