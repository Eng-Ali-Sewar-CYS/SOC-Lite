"""Summarize local JSON security events into a self-contained HTML report."""
import argparse
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

LEVELS = ("critical", "high", "medium", "low", "info")


def validate(data):
    if not isinstance(data, list):
        raise ValueError("Expected an array of events")
    events = []
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict):
            raise ValueError(f"Event {i} must be an object")
        try:
            timestamp = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("timezone required")
            severity = e["severity"].lower()
            if severity not in LEVELS:
                raise ValueError("invalid severity")
            if not all(isinstance(e[k], str) and e[k].strip() for k in ("source", "category", "message")):
                raise ValueError("missing text")
        except (KeyError, TypeError, AttributeError, ValueError) as err:
            raise ValueError(f"Invalid event {i}: {err}") from err
        events.append({"timestamp": timestamp.astimezone(timezone.utc).isoformat(),
                       "severity": severity, "source": e["source"],
                       "category": e["category"], "message": e["message"]})
    return sorted(events, key=lambda x: x["timestamp"], reverse=True)


def render(events):
    esc = html.escape
    counts = Counter(e["severity"] for e in events)
    categories = Counter(e["category"] for e in events)
    cards = "".join(f'<div class="card"><span>{level.title()}</span><strong>{counts[level]}</strong></div>' for level in LEVELS)
    bars = "".join(f'<div class="bar"><span>{esc(k)}</span><progress value="{n}" max="{max(len(events),1)}"></progress><b>{n}</b></div>' for k,n in categories.most_common())
    rows = "".join(f'<tr><td>{esc(e["timestamp"])}</td><td class="{e["severity"]}">{e["severity"].upper()}</td><td>{esc(e["source"])}</td><td>{esc(e["category"])}</td><td>{esc(e["message"])}</td></tr>' for e in events)
    return """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SOC-Lite | Security events</title><style>
body{margin:auto;max-width:1100px;padding:32px;font:15px system-ui;background:#0e1725;color:#e5edf7}h1{font-size:32px;margin:0}p{color:#aabbd0}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(115px,1fr));gap:12px}.card{background:#19283d;border:1px solid #334660;border-radius:12px;padding:16px}.card span{display:block;color:#acbbcc}.card strong{font-size:30px}.bar{display:grid;grid-template-columns:1fr 2fr 35px;gap:10px;align-items:center;margin:10px 0}progress{width:100%;accent-color:#5bceb5}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid #334660;overflow-wrap:anywhere}th{color:#aabbd0}.critical,.high{color:#ff9393}.medium{color:#ffd284}.low,.info{color:#92d8cb}.scroll{overflow-x:auto}small{color:#aabbd0}</style><body>
<h1>SOC-Lite</h1><p>Local security event overview · """ + str(len(events)) + """ events · UTC</p><div class="cards">""" + cards + """</div><h2>Event categories</h2>""" + (bars or "<p>No events.</p>") + """<h2>Event timeline</h2><div class="scroll"><table><thead><tr><th>Timestamp (UTC)</th><th>Severity</th><th>Source</th><th>Category</th><th>Message</th></tr></thead><tbody>""" + rows + """</tbody></table></div><p><small>Imported severity is provided by the event source; no automatic incident confirmation.</small></p></body></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("--output", type=Path, default=Path("report.html"))
    args = parser.parse_args()
    try:
        if args.events.resolve() == args.output.resolve():
            raise ValueError("output must not overwrite input")
        events = validate(json.loads(args.events.read_text(encoding="utf-8")))
        args.output.write_text(render(events), encoding="utf-8")
        print(f"Generated {args.output} ({len(events)} events)")
    except (OSError, ValueError) as err:
        parser.exit(2, f"SOC-Lite: {err}\n")


if __name__ == "__main__":
    main()

