"""Port watch: baseline, confirmation, the owner's "I expect this", and that the alert really goes out."""
import socket
import threading
import unittest

import alerts
import discover
import ports
import server
import settings
import store
from tests.test_server_auth import Client

T0, STEP = 1_000_000.0, 300


class FakeNet:
    def __init__(self, *open_):
        self.open, self.asked = set(open_), 0

    def connect(self, ip, port):
        self.asked += 1
        return port in self.open

    def fingerprint(self, ip, port):
        return discover.Finding(port=port, kind="tcp", product=f"Thing {port}")


class PortWatchTests(unittest.TestCase):
    def setUp(self):
        self.store = store.Store(":memory:")
        self.net = FakeNet(22, 8001)
        self.w = ports.PortWatch(self.store, self.net)
        self.now = T0

    def look(self, known=None, after=STEP, skip=()):
        ev = self.w.look(101, "web", "10.0.0.5", known or {}, set(skip), self.now)
        self.now += after
        return ev

    def new(self):
        return [c["key"] for c in self.w.conditions({101: ("web", "pve")})]

    def test_first_look_is_the_baseline(self):
        self.assertIn("Learned 2 open ports", self.look()[0]["text"])
        self.look()
        self.assertEqual(self.new(), [])
        self.assertEqual(self.w.view({101: ("web", "pve")})[0]["expected"], [22, 8001])

    def test_uncommon_port_found_by_the_full_check_and_confirmed(self):
        self.look(after=ports.FULL_EVERY)
        self.net.open.add(4444)
        self.look()
        self.assertEqual(self.new(), [])                       # seen once: could be a passing connection
        self.look()
        self.assertEqual(self.new(), ["port:101:4444"])
        self.assertIn("Thing 4444", self.w.conditions({101: ("web", "pve")})[0]["title"])
        for _ in range(5):
            self.look()
        self.assertEqual(self.new(), ["port:101:4444"])        # stays until someone says so

    def test_common_port_comes_from_discovery_without_a_full_check(self):
        self.look()
        self.net.asked = 0
        self.look({22: "SSH", 80: "nginx"})
        self.look({22: "SSH", 80: "nginx"})
        self.assertEqual(self.new(), ["port:101:80"])
        self.assertLess(self.net.asked, 10)

    def test_expect_and_close(self):
        self.look()
        for _ in range(2):
            self.look({80: "nginx", 81: "admin"})
        self.assertTrue(self.w.expect(101, 80))
        self.assertFalse(self.w.expect(101, 80))
        self.assertFalse(self.w.expect(999, 80))
        self.assertEqual(self.new(), ["port:101:81"])
        self.look()
        self.assertEqual(self.new(), ["port:101:81"])          # one miss isn't closed
        self.look()
        self.assertEqual(self.new(), [])
        again = ports.PortWatch(self.store, self.net)          # survives a restart
        self.assertEqual(again.state["101"]["expected"], [22, 80, 8001])

    def test_random_port_that_moves_is_not_news(self):
        self.net.open = {22, 40001}
        self.look(after=ports.FULL_EVERY)
        self.net.open = {22, 50002}
        self.look()
        self.assertIn("moved from 40001 to 50002", self.look()[0]["text"])
        self.assertEqual(self.new(), [])
        self.net.open.add(50003)                               # one more than before is news
        self.now += ports.FULL_EVERY
        self.look()
        self.look()
        self.assertEqual(self.new(), ["port:101:50003"])

    def test_silent_guest_doesnt_become_an_empty_baseline(self):
        self.net.open = set()
        self.assertEqual(self.look(), [])
        self.assertEqual(self.w.state, {})

    def test_skipped_ports_are_never_tried(self):
        self.look(skip=(8001,))
        self.assertEqual(self.w.state["101"]["expected"], [22])


class NetTests(unittest.TestCase):
    def test_connecting_to_itself_is_not_an_open_port(self):
        class Me:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def getsockname(self): return ("10.0.0.5", 40000)
            getpeername = getsockname
        real, socket.create_connection = socket.create_connection, lambda *a: Me()
        try:
            self.assertFalse(discover.Net().connect("10.0.0.5", 40000))
        finally:
            socket.create_connection = real


class AlertTests(unittest.TestCase):
    def run_engine(self, cond, rounds_present, rounds=60):
        e, out = alerts.AlertEngine({}, started=0), []
        for i in range(rounds):
            out += e.process([cond] if i < rounds_present else [], T0 + 15 * i, settings.DEFAULTS["alerts"], [], "lab")
        return [i["state"] for n in out for i in n.items]

    def test_one_time_ip_change_is_sent_and_has_no_recovery(self):
        c = {"key": "guest:1:ip", "kind": "ip_changed", "severity": "warning", "title": "x", "target": 1, "node": "n"}
        self.assertEqual(self.run_engine(c, 1), ["fire"])

    def test_new_port_is_sent(self):
        c = {"key": "port:1:80", "kind": "service_appeared", "severity": "warning", "title": "x", "target": 1, "node": "n"}
        self.assertEqual(self.run_engine(c, 60), ["fire"])


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.c = server.build_collector({"PULSE_PVE": "demo"})
        self.c.poll_fast()
        self.c.poll_slow()
        self.c.poll_discovery()
        self.c.poll_ports()
        self.srv = server.serve(self.c, "127.0.0.1", 0)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.admin, self.anon = Client(base), Client(base)
        self.admin.login()

    def test_admin_only_and_expect_clears_the_warning(self):
        self.assertEqual(self.anon.req("GET", "/api/ports")[0], 401)
        self.assertEqual(self.anon.req("POST", "/api/ports/expect", {"guest": 1, "port": 1})[0], 401)
        g = self.admin.req("GET", "/api/ports")[1]["guests"][0]
        self.c.ports_seen.state[str(g["guest"])]["new"]["4444"] = {"first": T0, "hits": 2, "misses": 0, "product": "x"}
        self.c.poll_alerts()
        key = f"port:{g['guest']}:4444"
        self.assertIn(key, [a["key"] for a in self.c.snapshot()["attention"]])
        for bad in ({}, {"guest": g["guest"], "port": 5}, {"guest": [1], "port": 4444}, {"guest": g["guest"], "port": True}):
            self.assertEqual(self.admin.req("POST", "/api/ports/expect", bad)[0], 400, bad)
        self.assertEqual(self.admin.req("POST", "/api/ports/expect", {"guest": g["guest"], "port": 4444})[0], 200)
        self.assertNotIn(key, [a["key"] for a in self.c.snapshot()["attention"]])
        self.c.poll_alerts()
        self.assertNotIn(key, self.c.engine.states)
