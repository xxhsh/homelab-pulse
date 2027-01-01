"""Sign-in watch: does every page that asks for a sign-in still ask for one?

Each web page on a guest gets one harmless GET, without a password. What it did the first time is
remembered. A page that asked for a sign-in and now opens without one is a condition for the alert
engine, until it asks again or its owner says that's intended.

It never tries a password. Some apps only ask once their page has loaded in a browser: for the ones
in catalog.SIGNIN it looks at an address that does tell, and for the rest it says it can't see it.
"""
import copy
import threading

import catalog
from ports import RANDOM_FROM

CONFIRM = 2                  # looks in a row that open without a sign-in before it counts
RETRY_S = 24 * 3600          # a port that isn't a web page is asked again after a day


class SigninWatch:
    """State, kept in the store: {guest key: {port: {product, tls, path, asks, open, since}}}.
    `asks`: True/False as first seen, None = can't tell. `open`: looks in a row without a sign-in."""

    KEY = "signin_watch"

    def __init__(self, store, net):
        self.store, self.net = store, net
        self.lock = threading.Lock()         # the check loop and the settings page both write
        self.state = store.get(self.KEY) or {}
        self.not_web = {}                    # (guest key, port) -> when it was asked

    def look(self, key, name, ip, services, ports, now):
        """One look at a running guest. `services`: findings from discovery; `ports`: every port the
        port watch knows, for pages on ports discovery doesn't try. Returns activity events."""
        key = str(key)
        with self.lock:
            pages = copy.deepcopy(self.state.get(key, {}))
        found = {f.port: f for f in services if f.scheme}
        seen = {f.port for f in services}
        for p in sorted(set(ports) - seen - {int(p) for p in pages}):
            if p in catalog.NO_HTTP or p >= RANDOM_FROM or now - self.not_web.get((key, p), -RETRY_S) < RETRY_S:
                continue
            f = self._identify(ip, p)
            if f and f.scheme:
                found[p] = f
            else:
                self.not_web[(key, p)] = now
        looks = {}
        for p in sorted(set(found) | {int(p) for p in pages}):
            old, f = pages.get(str(p), {}), found.get(p)
            product = f.product if f else old["product"]
            tls = f.kind == "tls" if f else old["tls"]
            # a known app keeps its address even if it isn't recognised this time
            path = catalog.SIGNIN.get(product, old.get("path", "/"))
            saw = self._ask(ip, p, tls, path or "/")
            if saw == "open" and path is None and not old.get("asks"):
                saw = None                       # its first page is always open: that tells nothing
            looks[p] = (product, tls, path, saw)
        with self.lock:
            return self._merge(key, name, looks, now)

    def _identify(self, ip, port):
        try:
            return self.net.fingerprint(ip, port)
        except Exception:  # noqa: BLE001 - an odd service mustn't stop the watch
            return None

    def _ask(self, ip, port, tls, path):
        try:
            return self.net.signin(ip, port, tls, path)
        except Exception:  # noqa: BLE001
            return None

    def _merge(self, key, name, looks, now):
        pages, events = self.state.setdefault(key, {}), []
        before = copy.deepcopy(pages)
        for p, (product, tls, path, saw) in looks.items():
            e = pages.setdefault(str(p), {"asks": None, "open": 0, "since": None})
            e.update(product=product, tls=tls, path=path)
            if saw == "asks":
                if e["asks"] is False:
                    events.append({"ts": now, "kind": "discovery", "level": "ok",
                                   "text": f"{product} on {name} now asks for a sign-in"})
                e.update(asks=True, open=0, since=None)
            elif saw == "open" and e["asks"] is None:
                e["asks"] = False
            elif saw == "open" and e["asks"]:
                e.update(open=min(e["open"] + 1, CONFIRM), since=e["since"] or now)
            elif saw == "down":
                e.update(open=0, since=None)     # nobody can open it, so there's nothing to warn about
        if pages != before:
            self._save()
        return events

    def _save(self):
        self.store.put(self.KEY, self.state)

    def expect(self, key, port):
        """The owner meant to turn the sign-in off. False when there is no such warning."""
        with self.lock:
            e = self.state.get(str(key), {}).get(str(port))
            if not e or not e["asks"] or e["open"] < CONFIRM:
                return False
            e.update(asks=False, open=0, since=None)
            self._save()
            return True

    def conditions(self, guests):
        """Pages that stopped asking, as alert conditions. `guests`: {vmid: (name, node)}."""
        with self.lock:
            return [{"key": f"signin:{v}:{p}", "kind": "signin_gone", "severity": "warning",
                     "title": f"{e['product']} on {guests[v][0]} no longer asks for a sign-in (port {p})",
                     "target": v, "node": guests[v][1]}
                    for v in sorted(guests) for p, e in self._pages(v) if e["asks"] and e["open"] >= CONFIRM]

    def _pages(self, vmid):
        return sorted(self.state.get(str(vmid), {}).items(), key=lambda x: int(x[0]))

    def view(self, guests):
        """For the settings page: one row per web page."""
        out = []
        with self.lock:
            for v in sorted(guests):
                pages = self._pages(v)
                for p, e in pages:
                    gone = bool(e["asks"]) and e["open"] >= CONFIRM
                    status = "gone" if gone else {True: "asks", False: "open", None: "unknown"}[e["asks"]]
                    https = next((int(q) for q, o in pages if o["tls"] and o["product"] == e["product"]), None)
                    out.append({"guest": v, "name": guests[v][0], "port": int(p), "product": e["product"],
                                "status": status, "since": e["since"] if gone else None, "https": e["tls"],
                                "https_port": None if e["tls"] else https})
        return out
