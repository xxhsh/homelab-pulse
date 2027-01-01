"""Port watch: which TCP ports each guest has open, against the ones its owner expects.

Discovery only tries the common ports. This looks at all of them every few hours, and keeps an eye on
anything new in between. The first full look at a guest is its baseline. A port that turns up later
is a condition for the alert engine until it is marked as expected or closes again.

It only looks and reports; it never changes a guest.
"""
import copy
import threading

import discover

ALL_PORTS = range(1, 65536)
CHUNK = 2048                 # ports per batch, so a full scan stays small in memory
WORKERS = 64
FULL_EVERY = 6 * 3600
CONFIRM = 2                  # looks in a row before a port counts as new
DROP = 2                     # misses in a row before a new port counts as closed again
# Linux hands these out at random, so a service using one gets another number when it restarts.
RANDOM_FROM = 32768


def open_ports(net, ip, ports):
    ports, out = tuple(ports), []
    for i in range(0, len(ports), CHUNK):
        out += discover.scan(net, ip, ports[i:i + CHUNK], WORKERS)
    return out


class PortWatch:
    """State, kept in the store: {guest key: {"expected": [port], "new": {port: {first, hits, misses,
    product}}, "last_full": ts}}. Ports are strings in "new" because the store holds JSON."""

    KEY = "port_watch"

    def __init__(self, store, net):
        self.store, self.net = store, net
        self.lock = threading.Lock()         # the scan loop and the settings page both write
        self.state = store.get(self.KEY) or {}

    def look(self, key, name, ip, known, skip, now):
        """One look at a running guest. `known`: {port: product} from discovery. Returns events."""
        with self.lock:
            g = copy.deepcopy(self.state.get(str(key)))
        full = g is None or now - g["last_full"] >= FULL_EVERY
        if full:
            found = open_ports(self.net, ip, (p for p in ALL_PORTS if p not in skip))
        else:
            recheck = {int(p) for p in g["new"]} | {p for p in g["expected"] if p >= RANDOM_FROM}
            found = open_ports(self.net, ip, sorted(recheck - set(known) - set(skip)))
        found = set(found) | set(known)
        if full and not found:
            return []                        # nothing answered at all: more likely a network hiccup
        products = {}
        if g is not None:
            for p in found - set(g["expected"]):
                if str(p) not in g["new"]:
                    products[p] = known.get(p) or self._product(ip, p)
        with self.lock:
            return self._merge(str(key), name, found, products, full, now)

    def _product(self, ip, port):
        try:
            return self.net.fingerprint(ip, port).product
        except Exception:  # noqa: BLE001 - an odd service mustn't stop the watch
            return "TCP service"

    def _merge(self, key, name, found, products, full, now):
        g = self.state.get(key)
        if g is None:
            self.state[key] = {"expected": sorted(found), "new": {}, "last_full": now}
            self._save()
            return [{"ts": now, "kind": "discovery", "level": "info",
                     "text": f"Learned {len(found)} open port{'' if len(found) == 1 else 's'} on {name}"}]
        events = []
        if full:
            g["last_full"] = now
        for p in sorted(found - set(g["expected"])):
            n = g["new"].setdefault(str(p), {"first": now, "hits": 0, "misses": 0,
                                             "product": products.get(p, "TCP service")})
            n.update(hits=n["hits"] + 1, misses=0)
            if n["hits"] != CONFIRM or p < RANDOM_FROM:
                continue
            moved = next((e for e in g["expected"] if e >= RANDOM_FROM and e not in found), None)
            if moved is not None:
                g["expected"] = sorted(set(g["expected"]) - {moved} | {p})
                del g["new"][str(p)]
                events.append({"ts": now, "kind": "discovery", "level": "info",
                               "text": f"Random port on {name} moved from {moved} to {p}"})
        for p in [p for p in g["new"] if int(p) not in found]:
            n = g["new"][p]
            n["misses"] += 1
            if n["misses"] >= DROP or n["hits"] < CONFIRM:
                del g["new"][p]
        self._save()
        return events

    def _save(self):
        self.store.put(self.KEY, self.state)

    def expect(self, key, port):
        """The owner recognises a new port. False when there is no such new port."""
        with self.lock:
            g = self.state.get(str(key))
            if not g or str(port) not in g["new"]:
                return False
            del g["new"][str(port)]
            g["expected"] = sorted(set(g["expected"]) | {port})
            self._save()
            return True

    def ports(self, key):
        """Every port known on this guest."""
        with self.lock:
            g = self.state.get(str(key), {})
            return set(g.get("expected", ())) | {int(p) for p in g.get("new", {})}

    def conditions(self, guests):
        """Confirmed new ports as alert conditions. `guests`: {vmid: (name, node)}."""
        out = []
        with self.lock:
            for vmid in sorted(guests):
                name, node = guests[vmid]
                for p, n in sorted(self.state.get(str(vmid), {}).get("new", {}).items(), key=lambda x: int(x[0])):
                    if n["hits"] >= CONFIRM:
                        out.append({"key": f"port:{vmid}:{p}", "kind": "service_appeared", "severity": "warning",
                                    "title": f"New open port on {name}: {p} ({n['product']})",
                                    "target": vmid, "node": node})
        return out

    def view(self, guests):
        """For the settings page: per guest, what is expected and what is new."""
        with self.lock:
            return [{"guest": v, "name": guests[v][0], "expected": list(g["expected"]), "checked": g["last_full"],
                     "new": [{"port": int(p), "product": n["product"], "since": n["first"]}
                             for p, n in sorted(g["new"].items(), key=lambda x: int(x[0])) if n["hits"] >= CONFIRM]}
                    for v in sorted(guests) if (g := self.state.get(str(v)))]
