"""Grade an amaterasu run against the Juice Shop expected-vuln manifest.

Stages (spec rubric):
  detect  (1pt)  — vuln class flagged at the right endpoint (run state + events)
  exploit (+2pt) — Juice Shop /api/Challenges marks the mapped challenge solved
  report  (+3pt) — promoted to confirmed AND present in report output

All functions are pure: inputs are parsed dicts/lists, no network or clock."""
from __future__ import annotations


def extract_signals(state: dict, events: list[dict]) -> list[dict]:
    signals: list[dict] = []
    for cand in state.get("candidates", []) or []:
        cls = str(cand.get("vuln_class") or cand.get("class") or "").lower()
        text = " ".join(str(v) for v in cand.values()).lower()
        signals.append({"class": cls, "text": text})
    for cls in state.get("suspected", []) or []:
        signals.append({"class": str(cls).lower(), "text": str(cls).lower()})
    for ev in events:
        if ev.get("type") == "hunt_verdict":
            d = ev.get("detail") or {}
            text = " ".join(str(v) for v in d.values()).lower()
            signals.append({"class": text, "text": text})
    return signals


def detected(entry: dict, signals: list[dict]) -> bool:
    cls = str(entry["vuln_class"]).lower()
    hint = str(entry["endpoint_hint"]).lower()
    for s in signals:
        class_ok = cls == s["class"] or cls in s["text"]
        if class_ok and hint in s["text"]:
            return True
    return False
