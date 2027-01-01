"""Sign-in watch: what counts as asking, what is remembered, and that the warning can be answered."""
import http.server
import threading
import unittest

import alerts
import catalog
import discover
import server
import settings
import signin
import store
from tests.test_server_auth import Client

T0, STEP = 1_000_000.0, 300
GUESTS = {101: ("web", "pve")}
PAGES = {   # path -> (status, location, body)
    "/open": (200, None, "<h1>Dashboard</h1>"),
    "/form": (200, None, "<form><input name=p type='password'></form>"),
    "/basic": (401, None, ""),
    "/refused": (403, None, ""),
    "/to-login": (302, "/accounts/login/?next=/", ""),
    "/to-dash": (302, "/to-form", ""),
    "/to-form": (303, "form", ""),
    "/to-https": (301, "https://127.0.0.1/login", ""),
    "/to-sso": (302, "https://auth.example.org/?rd=x", ""),
    "/to-elsewhere": (302, "http://example.org/", ""),
    "/loop": (302, "/loop", ""),
    "/authors": (302, "/authors/list", ""),
    "/authors/list": (200, None, "Authors"),
    "/broken": (502, None, ""),
    "/missing": (404, None, ""),
}


class Site(http.server.BaseHTTPRequestHandler):
    asked = []

    def do_GET(self):
        Site.asked.append(dict(self.headers))
        status, location, body = PAGES[self.path.split("?")[0]]
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class AskingTests(unittest.TestCase):
    def test_what_counts_as_asking(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port, net = srv.server_address[1], discover.Net()
        want = {"/open": "open", "/form": "asks", "/basic": "asks", "/refused": "asks", "/to-login": "asks",
                "/to-dash": "asks", "/to-https": None, "/to-sso": "asks", "/to-elsewhere": None, "/loop": None,
                "/authors": "open", "/broken": None, "/missing": None}
        try:
            for path, answer in want.items():
                self.assertEqual(net.signin("127.0.0.1", port, False, path), answer, path)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse([h for h in Site.asked if "Authorization" in h or "Cookie" in h])
        self.assertEqual(net.signin("127.0.0.1", port, False), "down")


class FakeNet:
    def __init__(self):
        self.answer, self.asked, self.fingerprinted = {}, [], []

    def signin(self, ip, port, tls, path="/"):
        self.asked.append((port, path))
        return self.answer.get(port)

    def fingerprint(self, ip, port):
        self.fingerprinted.append(port)
        return web(port, "Hidden page") if port == 8001 else discover.Finding(port=port, kind="tcp", product="TCP service")


def web(port, product="Paperless-ngx", kind="http"):
    return discover.Finding(port=port, kind=kind, product=product, scheme="https" if kind == "tls" else "http")


class SigninWatchTests(unittest.TestCase):
    def setUp(self):
        self.store, self.net, self.now = store.Store(":memory:"), FakeNet(), T0
        self.w = signin.SigninWatch(self.store, self.net)

    def look(self, *services, ports=()):
        ev = self.w.look(101, "web", "10.0.0.5", services or [web(80)], set(ports), self.now)
        self.now += STEP
        return ev

    def answers(self, *seq, port=80):
        for a in seq:
            self.net.answer[port] = a
            self.look()

    def gone(self):
        return [c["key"] for c in self.w.conditions(GUESTS)]

    def status(self):
        return {p["port"]: p["status"] for p in self.w.view(GUESTS)}

    def test_warns_after_two_looks_and_resolves_when_it_asks_again(self):
        self.answers("asks", "open")
        self.assertEqual(self.gone(), [])
        self.answers("open")
        self.assertEqual(self.gone(), ["signin:101:80"])
        self.assertIn("Paperless-ngx on web no longer asks", self.w.conditions(GUESTS)[0]["title"])
        self.answers("asks")
        self.assertEqual(self.gone(), [])

    def test_errors_change_nothing_and_a_closed_page_is_no_warning(self):
        self.answers("asks", None, None, None)
        self.assertEqual(self.status(), {80: "asks"})
        self.answers("open", None, "open")
        self.assertEqual(self.gone(), ["signin:101:80"])
        self.answers("down")
        self.assertEqual(self.gone(), [])
        self.answers("open", "open")                           # still remembered as one that should ask
        self.assertEqual(self.gone(), ["signin:101:80"])

    def test_always_open_page_never_warns_until_it_has_asked_once(self):
        self.answers("open", "open", "open")
        self.assertEqual((self.gone(), self.status()), ([], {80: "open"}))
        self.net.answer[80] = "asks"
        self.assertIn("now asks", self.look()[0]["text"])
        self.answers("open", "open")
        self.assertEqual(self.gone(), ["signin:101:80"])

    def test_expect_and_restart(self):
        self.answers("asks", "open")
        self.assertFalse(self.w.expect(101, 80))               # nothing to answer yet
        self.w = signin.SigninWatch(self.store, self.net)      # a restart forgets nothing
        self.answers("open")
        self.assertTrue(self.w.expect(101, 80))
        self.assertFalse(self.w.expect(101, 80))
        self.answers("open", "open")
        self.assertEqual(self.gone(), [])

    def test_known_apps(self):
        self.net.answer = {8123: "open", 9583: "asks"}
        self.look(web(3001, "Uptime Kuma"), web(8123, "Home Assistant"), web(9583, "Home Assistant"))
        # Home Assistant: only its first page, never its API
        self.assertEqual(self.net.asked, [(3001, "/metrics"), (8123, "/"), (9583, "/")])
        self.look(web(3001, "Web app"))                        # not recognised once: same address
        self.assertEqual(self.net.asked[3], (3001, "/metrics"))
        self.assertEqual((self.status()[8123], self.status()[9583]), ("unknown", "asks"))
        self.assertIsNone(catalog.SIGNIN["Home Assistant"])

    def test_pages_on_uncommon_ports(self):
        self.net.answer[8001] = "asks"
        for _ in range(3):
            self.look(web(80), ports=(80, 1883, 4444, 8001, 50000))
        self.assertEqual(self.net.fingerprinted, [4444, 8001])  # once each; never MQTT or random ports
        self.assertEqual(self.status()[8001], "asks")

    def test_view_points_to_https(self):
        self.net.answer = {80: "asks", 443: "asks", 81: "asks"}
        self.look(web(80), web(443, kind="tls"), web(81, "Other"))
        v = {p["port"]: (p["https"], p["https_port"]) for p in self.w.view(GUESTS)}
        self.assertEqual(v, {80: (False, 443), 443: (True, None), 81: (False, None)})


class MessageTests(unittest.TestCase):
    def test_sent_once_and_the_all_clear_doesnt_say_it_is_back(self):
        e, sent = alerts.AlertEngine({}, started=0), []
        for kind in ("signin_gone", "service_appeared"):
            c = {"key": "x:1", "kind": kind, "severity": "warning", "title": "A on b", "target": 1, "node": "n"}
            for i in range(60):
                sent += e.process([c] if i < 40 else [], T0 + 15 * i, settings.DEFAULTS["alerts"], [], "lab")
        self.assertEqual([n.title for n in sent], ["A on b", "Resolved: A on b (after 10 min)"] * 2)


class ApiTests(unittest.TestCase):
    def test_admin_only_and_expect_clears_the_warning(self):
        c = server.build_collector({"PULSE_PVE": "demo"})
        for step in (c.poll_fast, c.poll_slow, c.poll_discovery, c.poll_ports, c.poll_signins):
            step()
        srv = server.serve(c, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        admin, anon = Client(base), Client(base)
        admin.login()
        self.assertEqual(anon.req("GET", "/api/signins")[0], 401)
        self.assertEqual(anon.req("POST", "/api/signins/expect", {"guest": 1, "port": 1})[0], 401)
        page = next(p for p in admin.req("GET", "/api/signins")[1]["pages"] if p["status"] == "asks")
        body, key = {"guest": page["guest"], "port": page["port"]}, f"signin:{page['guest']}:{page['port']}"
        self.assertEqual(admin.req("POST", "/api/signins/expect", body)[0], 400)
        c.signins.state[str(page["guest"])][str(page["port"])].update(open=2, since=T0)
        c.poll_alerts()
        self.assertIn(key, [a["key"] for a in c.snapshot()["attention"]])
        self.assertEqual(c.engine.states[key]["state"], "firing")
        for bad in ({}, {"guest": [1], "port": 80}, {"guest": page["guest"], "port": True}):
            self.assertEqual(admin.req("POST", "/api/signins/expect", bad)[0], 400, bad)
        self.assertEqual(admin.req("POST", "/api/mutes", {"target": key, "minutes": 60})[0], 200)
        self.assertEqual(admin.req("POST", "/api/signins/expect", body)[0], 200)
        self.assertNotIn(key, [a["key"] for a in c.snapshot()["attention"]])
        c.poll_alerts()
        self.assertNotIn(key, c.engine.states)
