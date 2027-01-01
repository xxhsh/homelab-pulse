"""The alert state machine: conditions in, notifications out. Pure; no I/O, no clock of its own.

A condition is {key, kind, severity, title, target, node?} that is true *right now*. Per key the
engine moves pending -> firing -> (gone). It debounces, groups what happens close together into one
message, holds non-critical messages during quiet hours, respects mutes, and keeps all of that in a
JSON-serialisable `states` dict so a restart doesn't re-send anything.
"""
import re
import time
from dataclasses import dataclass, field

IMMEDIATE = {"node_offline", "guest_stopped", "backup_failed", "warning", "service_appeared", "ip_changed",
             "signin_gone"}
ONE_SHOT = {"ip_changed"}      # something that happened, not something that lasts: there is no recovery
API_DELAY_S = 120
MAX_LINES = 10
RANK = {"critical": 3, "warning": 2, "info": 1}


@dataclass
class Notification:
    title: str
    message: str
    severity: str
    state: str                     # fire | resolve | repeat | update | summary | test
    items: list = field(default_factory=list)
    ts: float = 0.0
    net_down: bool = False         # internet is down: cloud channels can't deliver, skip them


def _minutes(hhmm):
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def in_quiet(quiet, now):
    if not quiet.get("enabled"):
        return False
    lt = time.localtime(now)
    cur, start, end = lt.tm_hour * 60 + lt.tm_min, _minutes(quiet["start"]), _minutes(quiet["end"])
    return start <= cur < end if start <= end else (cur >= start or cur < end)


def duration(seconds):
    m = int(seconds // 60)
    if m < 60:
        return f"{max(m, 1)} min"
    if m < 48 * 60:
        return f"{m // 60} h {m % 60} min" if m % 60 else f"{m // 60} h"
    return f"{m // 1440} days"


class AlertEngine:
    def __init__(self, saved, started, warmup_s=60, on_fire=None):
        self.states = dict(saved or {})
        self.states.setdefault("_outbox", {"opened": None, "items": []})
        self.states.setdefault("_quiet", [])
        self.states.setdefault("_pending", [])      # items from healed() waiting for the next process()
        # on_fire(key, condition, now) -> hold-until timestamp or None. Self-healing uses it to hold a
        # fire notification while a fix runs, so a fix that works sends one message instead of two.
        self.on_fire = on_fire
        self.started, self.warmup_s = started, warmup_s
        self.events = []           # activity events from the latest process() call
        self.recovered = set()     # keys that resolved in the latest call (for until-recovered mutes)

    def clear(self, key):
        self.states.pop(key, None)

    def healed(self, key, text):
        """A fix brought this condition back. If its fire was held (not sent yet), replace it with one
        "<x> was down; <what was done>" message; if it was already sent, mention the fix on recovery."""
        st = self.states.get(key)
        if not st or key.startswith("_"):
            return
        if st.get("sent"):
            st["note"] = text
            return
        st.pop("hold_until", None)
        st["healed"] = True
        title = re.sub(r" is down$", " was down", st["title"])
        self.states["_pending"].append({"key": key, "title": f"{title}; {text}", "severity": "info", "state": "healed",
                                        "since": st["since"], "kind": st["kind"], "node": st.get("node"),
                                        "duration": None})
        self.events.append({"ts": st["since"], "kind": "heal", "level": "ok", "text": f"Healed: {title}; {text}", "key": key})

    def annotate(self, key, text):
        """A fix didn't help (or couldn't run): release the held fire now, with a note."""
        st = self.states.get(key)
        if st and not key.startswith("_"):
            st["note"] = text
            if "hold_until" in st:
                st["hold_until"] = 0

    @staticmethod
    def _muted(key, c, mutes):
        names = {key}
        if isinstance(c.get("target"), int):
            names.add(f"guest:{c['target']}")
        if c.get("node"):
            names.add(f"node:{c['node']}")
        return any(m["target"] in names for m in mutes)

    def _delay(self, kind, cfg):
        if kind in IMMEDIATE:
            return 0
        return API_DELAY_S if kind == "api_down" else cfg["down_after_s"]

    def _item(self, st, key, state, now):
        return {"key": key, "title": st["title"], "severity": "info" if state == "resolve" else st["severity"],
                "state": state, "since": st["since"], "kind": st["kind"], "node": st.get("node"),
                "duration": now - st["since"] if state == "resolve" else None, "note": st.get("note")}

    def _event(self, st, key, state, now):
        if state == "fire":
            level, text = ("bad" if st["severity"] == "critical" else "warn"), st["title"]
        else:
            level, text = "ok", f"Resolved: {st['title']} (after {duration(now - st['since'])})"
        self.events.append({"ts": now, "kind": "alert", "level": level, "text": text, "key": key})

    def process(self, conditions, now, cfg, mutes, lab):
        self.recovered = set()
        heal_events = [e for e in getattr(self, "events", []) if e.get("kind") == "heal"]
        self.events = heal_events
        items, self.states["_pending"] = list(self.states["_pending"]), []
        present = {c["key"]: c for c in conditions if cfg["kinds"].get(c["kind"], True)}
        down_nodes = {c["node"] for c in present.values()
                      if c["kind"] == "node_offline" and c.get("node")}
        for key, c in present.items():
            st = self.states.get(key)
            muted = self._muted(key, c, mutes)
            if st is None:
                st = self.states[key] = {"state": "pending", "kind": c["kind"], "severity": c["severity"],
                                         "title": c["title"], "target": c.get("target"), "node": c.get("node"),
                                         "since": now, "sent": False, "last_sent": None}
            escalated = st["state"] == "firing" and RANK[c["severity"]] > RANK[st["severity"]]
            st.update(severity=c["severity"], title=c["title"], target=c.get("target"), node=c.get("node"))
            # Dependency suppression: a dead node already explains its guests/services.
            # Hold their alerts (state keeps running) instead of sending noise.
            suppressed = (c["kind"] in ("service_down", "guest_stopped", "warning")
                          and c.get("node") in down_nodes)
            if st["state"] == "pending" and now - st["since"] >= self._delay(c["kind"], cfg):
                st["state"] = "firing"
                self._event(st, key, "fire", now)
                if not muted and not suppressed:
                    hold = self.on_fire(key, c, now) if self.on_fire else None
                    if hold and hold > now:
                        st["hold_until"] = hold            # a fix is running; wait for its outcome
                    else:
                        items.append(self._item(st, key, "fire", now))
                        st.update(sent=True, last_sent=now)
            elif st["state"] == "firing" and not muted:
                if st.get("healed"):
                    continue
                if "hold_until" in st:
                    if now < st["hold_until"]:
                        continue
                    del st["hold_until"]
                    if not suppressed:
                        items.append(self._item(st, key, "fire", now))
                        st.update(sent=True, last_sent=now)
                elif not st["sent"] or escalated:          # mute ended, or got worse
                    if not suppressed:
                        items.append(self._item(st, key, "fire", now))
                        st.update(sent=True, last_sent=now)
                elif cfg["repeat_every_s"] and now - st["last_sent"] >= cfg["repeat_every_s"]:
                    items.append(self._item(st, key, "repeat", now))
                    st["last_sent"] = now
        warming = now < self.started + self.warmup_s
        for key in [k for k in self.states if not k.startswith("_") and k not in present]:
            st = self.states[key]
            if st["state"] == "pending":
                del self.states[key]
                continue
            if warming:
                continue                                  # checks may not be rediscovered yet
            del self.states[key]
            self.recovered.add(key)
            if st["kind"] in ONE_SHOT:
                continue
            self._event(st, key, "resolve", now)
            if st["sent"] and cfg["send_recovery"] and not self._muted(key, st, mutes):
                items.append(self._item(st, key, "resolve", now))
        # net_down from all firing states (not just this batch's present conditions): equivalent in
        # practice -- recovery deletes the state before this runs, and pending states aren't included.
        firing_kinds = {st.get("kind") for key, st in self.states.items()
                        if not key.startswith("_") and st.get("state") == "firing"}
        return self._deliver(items, now, cfg, lab, net_down="net_down" in firing_kinds)

    # -- grouping and quiet hours --

    def _deliver(self, items, now, cfg, lab, net_down=False):
        box = self.states["_outbox"]
        if items:
            if box["opened"] is None:
                box["opened"] = now
            box["items"] += items
        out = []
        if box["items"] and now - box["opened"] >= cfg["group_window_s"]:
            batch, box["items"], box["opened"] = box["items"], [], None
            quiet = in_quiet(cfg["quiet"], now)
            send = []
            for it in batch:
                held = quiet and (it["severity"] != "critical" or cfg["quiet"]["critical_too"])
                if not held:
                    send.append(it)
                elif it["state"] == "resolve":
                    queued = [q for q in self.states["_quiet"] if q["key"] == it["key"] and q["state"] == "fire"]
                    if queued:
                        queued[-1]["resolved"] = True
                    else:
                        self.states["_quiet"].append(it)
                else:
                    self.states["_quiet"].append(it)
            if send:
                out.append(self._build(send, now, lab, net_down=net_down))
        if self.states["_quiet"] and not in_quiet(cfg["quiet"], now):
            held, self.states["_quiet"] = self.states["_quiet"], []
            n = len(held)
            lines = [f"• {it['title']}" + (" (resolved)" if it.get("resolved") or it["state"] == "resolve" else "")
                     for it in held]
            out.append(Notification(f"While you were away: {n} alert{'s' if n != 1 else ''}", self._lines(lines),
                                    max((it["severity"] for it in held), key=RANK.get), "summary", held, now,
                                    net_down=net_down))
        return out

    @staticmethod
    def _lines(lines):
        extra = len(lines) - MAX_LINES
        return "\n".join(lines[:MAX_LINES] + ([f"…and {extra} more"] if extra > 0 else []))

    def _build(self, items, now, lab, net_down=False):
        states = {it["state"] for it in items}
        severity = max((it["severity"] for it in items), key=RANK.get)

        def line(it):
            if it["state"] == "resolve" and it["kind"] in ("service_appeared", "signin_gone"):
                return f"Resolved: {it['title']} (after {duration(it['duration'])})"   # nothing was gone: not "back"
            if it["state"] == "resolve":
                subject = re.sub(r" (is down|is offline|stopped unexpectedly)$", "", it["title"])
                return f"{subject} is back after {duration(it['duration'])}" + (f" ({it['note']})" if it.get("note") else "")
            if it["state"] == "healed":
                return it["title"]
            return f"Still: {it['title']}" if it["state"] == "repeat" else it["title"]

        suffix = " (internet is down \u2014 cloud notification channels skipped)" if net_down else ""
        if len(items) == 1:
            it = items[0]
            message = line(it) + (f"\n{it['note']}" if it.get("note") and it["state"] == "fire" else "") + suffix
            return Notification(line(it), message, severity, it["state"], items, now, net_down=net_down)
        state = states.pop() if len(states) == 1 else "update"
        nodes = {it.get("node") for it in items}
        all_down = all(it["kind"] == "service_down" for it in items) and len(nodes) == 1 and None not in nodes
        n = len(items)
        if all_down and state == "fire":
            title = f"{n} services down on {nodes.pop()}"
        elif all_down and state == "resolve":
            title = f"{n} services back on {nodes.pop()}"
        elif state == "resolve":
            title = f"{n} problems resolved on {lab}"
        else:
            title = f"{n} problems on {lab}"
        return Notification(title, self._lines([f"• {line(it)}" + (f" ({it['note']})" if it.get("note") and it["state"] == "fire" else "")
                                                for it in items]) + suffix, severity, state, items, now,
                                net_down=net_down)
