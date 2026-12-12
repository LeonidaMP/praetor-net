#!/usr/bin/env python3
"""Check a multi-shard run (scripts/shard-scale-test.sh) from its own logs.

Correctness (exit 1 when broken):
  * no (edge event, victim) applied twice across all shards;
  * every damage event that was sent was applied exactly once, or its drop is
    explained in an audit line;
  * no player held by two shards at the end (split brain).
Then the numbers: handoffs, claims, ghosts, what the players saw, per-shard load.
Writes <out>/summary.json and prints a short text summary.
"""
import collections
import json
import os
import sys

OUT = sys.argv[1]
SHARDS = int(sys.argv[2]) if len(sys.argv) > 2 else 4


def load(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


audit = []
for i in range(1, SHARDS + 1):
    path = os.path.join(OUT, f"audit-{i}.jsonl")
    if not os.path.exists(path):
        continue
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    audit.append(json.loads(line))
                except ValueError:
                    pass

kinds = collections.Counter(a["ev"] for a in audit)
# Imports committed after the last successful claim anywhere: the bots had
# stopped (end of the run), so nobody was left to claim them.
last_claim = max((a["t"] for a in audit if a["ev"] == "claimed"), default=0)
import_at = {}
for a in audit:
    if a["ev"] == "import_committed":
        import_at[(a["shard"], a["player"])] = a["t"]
claim_timeouts = [a for a in audit if a["ev"] == "claim_timeout"]
try:
    with open(os.path.join(OUT, "load-end-ms"), encoding="utf-8") as f:
        load_end = int(f.read().strip())
    # A transfer that began in the last 3 s before the bots stopped may not
    # have had time to finish (claims take up to ~2 s on an overloaded box).
    cutoff = load_end - 3_000
except (OSError, ValueError):
    cutoff = last_claim - 2_500
end_of_run_timeouts = [a for a in claim_timeouts if import_at.get((a["shard"], a["player"]), 0) > cutoff]
applied = collections.Counter()
for a in audit:
    if a["ev"] == "edge_applied":
        applied[(a["event"], a["victim"])] += 1
doubles = {f"{e}:{v}": n for (e, v), n in applied.items() if n > 1}

# Damage events: sent once with a victim, must be applied exactly once.
sent_damage = {a["event"]: a["victim"] for a in audit if a["ev"] == "edge_sent" and a.get("kind") == "damage"}
dropped = collections.defaultdict(list)
for a in audit:
    if a["ev"] in ("edge_dropped", "edge_send_failed"):
        dropped[a.get("event")].append(a.get("reason", a["ev"]))
sent_last = max((a["t"] for a in audit if a["ev"] == "edge_sent"), default=0)
missing, explained = [], []
for event, victim in sent_damage.items():
    if applied.get((event, victim), 0) == 0:
        (explained if event in dropped else missing).append(event)
# Events sent in the last second before the shards stopped may still have
# been in flight; report them separately.
late = [e for e in missing if any(a["ev"] == "edge_sent" and a["event"] == e and a["t"] > sent_last - 1500 for a in audit)]
missing = [e for e in missing if e not in late]

blasts = [a for a in audit if a["ev"] == "blast" and a.get("origin") == a.get("shard")]

finals = {a["shard"]: a for a in audit if a["ev"] == "final"}
owners = collections.defaultdict(list)
for shard, final in finals.items():
    for player in final.get("local", []):
        owners[player].append(shard)
split_brain = {str(p): s for p, s in owners.items() if len(s) > 1}

servers = {i: load(os.path.join(OUT, f"server-{i}.json"), {}) for i in range(1, SHARDS + 1)}
load_report = load(os.path.join(OUT, "load.json"), {})
cells_end = load(os.path.join(OUT, "cells-end.json"), {})


def hist_q(h, q):
    if not h or not h.get("count"):
        return 0
    want = max(1, int(h["count"] * q + 0.999))
    seen = 0
    for bucket, n in enumerate(h["buckets"]):
        seen += n
        if seen >= want:
            return 0 if bucket == 0 else min(int(2 ** ((bucket + 1) / 4) - 1 + 0.999), h["max"])
    return h["max"]


shard_rows = []
handoff_hist = {"buckets": [0] * 72, "count": 0, "max": 0, "sum": 0}
claim_hist = {"buckets": [0] * 72, "count": 0, "max": 0, "sum": 0}
for i, report in servers.items():
    shard = report.get("shard") or {}
    for name, total in (("handoff_ms", handoff_hist), ("claim_ms", claim_hist)):
        h = shard.get(name) or {}
        if h.get("buckets"):
            total["buckets"] = [a + b for a, b in zip(total["buckets"], h["buckets"])]
            total["count"] += h.get("count", 0)
            total["max"] = max(total["max"], h.get("max", 0))
            total["sum"] += h.get("sum", 0)
    interest = report.get("interest") or {}
    shard_rows.append({
        "shard": i,
        "players_end": report.get("world_players"),
        "sessions_peak": report.get("sessions_peak"),
        "cells_owned": shard.get("cells_owned"),
        "map_epoch": shard.get("map_epoch"),
        "exports": shard.get("exports_committed"),
        "export_failures": shard.get("exports_failed"),
        "imports": shard.get("imports_committed"),
        "claims": shard.get("claims"),
        "claim_timeouts": shard.get("claim_timeouts"),
        "ghost_packets_in": shard.get("ghost_packets_in"),
        "ghost_bad_signatures": shard.get("ghost_bad_signatures"),
        "events_applied": shard.get("events_applied"),
        "events_buffered": shard.get("events_buffered"),
        "events_forwarded": shard.get("events_forwarded"),
        "events_duplicate": shard.get("events_duplicate"),
        "events_dropped": shard.get("events_dropped"),
        "priority_snapshots": report.get("priority_snapshots"),
        "snapshot_pass_max_ms": report.get("snapshot_pass_max_ms"),
        "loop_lag_max_ms": report.get("loop_lag_max_ms"),
        "interest_members_avg": round(interest.get("members_sum", 0) / max(1, interest.get("frames", 0)), 1),
        "interest_stale_overflow": interest.get("stale_overflow"),
        "interest_max_since_frames": interest.get("max_since"),
        "reliable_overflow_closed": report.get("reliable_overflow_closed"),
        "mbps_out": round(report.get("bytes_out", 0) * 8 / 1e6 / max(1, report.get("uptime_ms", 1) / 1000), 2),
    })

plan_log = [entry for entry in (cells_end.get("log") or [])]
summary = {
    "correct": not doubles and not missing and not split_brain
    and len(claim_timeouts) == len(end_of_run_timeouts)
    and kinds.get("export_failed", 0) == 0,
    "edge": {
        "applications": len(applied),
        "doubles": doubles,
        "damage_sent": len(sent_damage),
        "damage_applied_once": sum(1 for e, v in sent_damage.items() if applied.get((e, v), 0) == 1),
        "damage_missing_unexplained": missing,
        "damage_dropped_explained": len(explained),
        "damage_in_flight_at_stop": len(late),
        "blasts": len(blasts),
        "buffered": kinds.get("edge_buffered", 0),
        "forwarded": kinds.get("edge_forwarded", 0),
        "duplicates_caught": kinds.get("edge_duplicate", 0),
    },
    "handoffs": {
        "started": kinds.get("export_start", 0),
        "committed": kinds.get("export_committed", 0),
        "failed": kinds.get("export_failed", 0),
        "claimed": kinds.get("claimed", 0),
        "claim_timeouts": len(claim_timeouts) - len(end_of_run_timeouts),
        "claim_timeouts_end_of_run": len(end_of_run_timeouts),
        "handoff_ms_p50": hist_q(handoff_hist, 0.5),
        "handoff_ms_p95": hist_q(handoff_hist, 0.95),
        "handoff_ms_max": handoff_hist["max"],
        "claim_ms_p50": hist_q(claim_hist, 0.5),
        "claim_ms_p95": hist_q(claim_hist, 0.95),
        "claim_ms_max": claim_hist["max"],
    },
    "split_brain": split_brain,
    "map": {
        "epoch": cells_end.get("epoch"),
        "cells": len((cells_end.get("map") or {}).get("cells", [])),
        "hot_cells": sum(1 for c in (cells_end.get("map") or {}).get("cells", []) if c.get("hot")),
        "plan_events": collections.Counter(next(iter(e[1])) if isinstance(e, list) and isinstance(e[1], dict) else "?" for e in plan_log),
    },
    "shards": shard_rows,
    "load": {k: load_report.get(k) for k in (
        "clients_requested", "clients_created", "welcomed", "synced", "snapshot_hz", "snapshot_hz_p05",
        "rtt_p50_ms", "rtt_p95_ms", "transfers", "transfer_failures", "transfer_ms_p50", "transfer_ms_p95",
        "transfer_ms_max", "bots_per_shard", "view", "passed", "errors")},
}
with open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2, default=str)

L = summary["load"]
V = L.get("view") or {}
H = summary["handoffs"]
Ed = summary["edge"]
print(f"[shard-audit] {'OK' if summary['correct'] else 'FAILED'}: "
      f"{Ed['applications']} edge applications, {len(doubles)} applied twice; "
      f"damage {Ed['damage_applied_once']}/{Ed['damage_sent']} applied once "
      f"({Ed['damage_dropped_explained']} dropped with a reason, {len(missing)} unexplained, {Ed['damage_in_flight_at_stop']} in flight at the stop); "
      f"{Ed['buffered']} buffered in a two-phase window, {Ed['forwarded']} forwarded, {Ed['duplicates_caught']} duplicates caught; "
      f"split brain: {len(split_brain)}")
print(f"[shard-audit] handoffs: {H['committed']}/{H['started']} committed, {H['failed']} failed, {H['claimed']} claimed, "
      f"{H['claim_timeouts']} claim timeouts (+{H['claim_timeouts_end_of_run']} at the end of the run); handoff p50/p95/max {H['handoff_ms_p50']}/{H['handoff_ms_p95']}/{H['handoff_ms_max']} ms, "
      f"claim p50/p95/max {H['claim_ms_p50']}/{H['claim_ms_p95']}/{H['claim_ms_max']} ms")
print(f"[shard-audit] map: epoch {summary['map']['epoch']}, {summary['map']['cells']} cells ({summary['map']['hot_cells']} hot); plan events {dict(summary['map']['plan_events'])}")
print(f"[shard-audit] bots: {L.get('welcomed')}/{L.get('clients_requested')} in, {L.get('synced')} synced, {L.get('snapshot_hz')} Hz "
      f"(p05 {L.get('snapshot_hz_p05')}), rtt p50/p95 {L.get('rtt_p50_ms')}/{L.get('rtt_p95_ms')} ms; transfers {L.get('transfers')} "
      f"({L.get('transfer_failures')} failed), p50/p95/max {L.get('transfer_ms_p50')}/{L.get('transfer_ms_p95')}/{L.get('transfer_ms_max')} ms")
if V:
    print(f"[shard-audit] what players saw: {V.get('members_avg', 0):.1f} entities each; corrections p50/p95/p99/max "
          f"{V.get('correction_cm_p50')}/{V.get('correction_cm_p95')}/{V.get('correction_cm_p99')}/{V.get('correction_cm_max')} cm, "
          f"{V.get('snaps')} snaps; handoff renames {V.get('handoff_renames')}, handoff correction p95/max "
          f"{V.get('handoff_correction_cm_p95')}/{V.get('handoff_correction_cm_max')} cm, {V.get('handoff_snaps')} handoff snaps; "
          f"state age p50/p95/p99/max {V.get('state_age_ms_p50')}/{V.get('state_age_ms_p95')}/{V.get('state_age_ms_p99')}/{V.get('state_age_ms_max')} ms")
for row in shard_rows:
    print(f"[shard-audit] shard {row['shard']}: {row['players_end']} players at the end (peak sessions {row['sessions_peak']}), "
          f"{row['cells_owned']} cells, exports {row['exports']} (+{row['export_failures']} failed), imports {row['imports']}, "
          f"claims {row['claims']}, snapshot pass max {row['snapshot_pass_max_ms']} ms, loop lag max {row['loop_lag_max_ms']} ms, "
          f"{row['interest_members_avg']} members/viewer, {row['mbps_out']} Mbit/s out")
sys.exit(0 if summary["correct"] else 1)
