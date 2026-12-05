#!/usr/bin/env python3
"""
Audit Key Access — log every credential read with caller, timestamp,
purpose and result; report recent accesses; flag suspicious patterns.

Modes:
    log <key_name> <purpose> <result>   Record an access (name only)
    read <key_name> <purpose>           Read a key from the environment,
                                        log the access, report name +
                                        length only
    report                              Show the last 50 accesses
    anomalies                           Detect suspicious patterns
                                        (exit 1 when any fire)

VALUE SAFETY: no mode ever prints or stores a credential value or any
fragment of one. The audit log records the key NAME, a hash of the name,
and — for successful reads — the value's length. `read` returns the
value to its in-process caller only; on the CLI it prints name + length.

Audit log location: --log PATH (before the mode), else
$KEY_AUDIT_LOG, else ./logs/key-access-audit.jsonl.
Anomaly thresholds: JSON file at $KEY_AUDIT_CONFIG, merged over the
built-in defaults below.
"""
import hashlib
import inspect
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

DEFAULT_PATTERNS = {
    "rapid_access": {"max_per_minute": 10, "window_minutes": 5},
    "multiple_keys": {"max_keys_per_hour": 20, "window_hours": 1},
    "failed_reads": {"threshold": 5, "window_minutes": 10},
    "off_hours": {"hours": list(range(0, 6))},  # 00:00-06:00 local
}


def load_patterns():
    patterns = json.loads(json.dumps(DEFAULT_PATTERNS))
    cfg = os.environ.get("KEY_AUDIT_CONFIG")
    if cfg and Path(cfg).exists():
        overrides = json.loads(Path(cfg).read_text())
        for name, values in overrides.items():
            if name in patterns and isinstance(values, dict):
                patterns[name].update(values)
    return patterns


SUSPICIOUS_PATTERNS = load_patterns()


def resolve_log_path(argv):
    """--log PATH as the first two args wins; then env; then default."""
    if len(argv) >= 3 and argv[1] == "--log":
        return Path(argv[2]), argv[:1] + argv[3:]
    env = os.environ.get("KEY_AUDIT_LOG")
    if env:
        return Path(env), argv
    return Path("logs") / "key-access-audit.jsonl", argv


AUDIT_LOG = None  # set in main() via resolve_log_path


def get_caller_info():
    """Identify the calling script/function via frame inspection."""
    frame = inspect.currentframe()
    try:
        for _ in range(3):
            frame = frame.f_back
        if frame:
            filename = frame.f_code.co_filename
            func = frame.f_code.co_name
            lineno = frame.f_lineno
            try:
                filename = str(Path(filename).relative_to(Path.cwd()))
            except ValueError:
                filename = Path(filename).name
            return f"{filename}:{func}:{lineno}"
        return "unknown"
    finally:
        del frame


def log_access(key_name, purpose, result, extra=None):
    entry = {
        "timestamp": datetime.now().isoformat(),
        "key_name": key_name,
        "purpose": purpose,
        "result": result,  # "success", "not_found", "permission_denied", ...
        "caller": get_caller_info(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "user": os.getenv("USER", "unknown"),
        # Hash of the key NAME (never of the value) for grouping.
        "key_hash": hashlib.sha256(key_name.encode()).hexdigest()[:16]
        if key_name else None,
    }
    if extra:
        entry.update(extra)

    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
    return entry


def read_key(key_name, purpose, source_hint=None):
    """Read a key from the environment and log the access.

    Returns the value to the caller. The log entry records only the
    value's length — never the value, and never a prefix/fragment.
    """
    val = os.getenv(key_name)
    result = "success" if val else "not_found"

    extra = {}
    if source_hint:
        extra["source"] = source_hint
    if val:
        extra["key_length"] = len(val)

    log_access(key_name, purpose, result, extra)
    return val


def load_entries():
    entries = []
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return entries


def show_report(limit=50):
    if not AUDIT_LOG.exists():
        print("⚪ No audit log yet")
        return 0

    entries = load_entries()
    print(f"\n📊 Key Access Audit — Last {min(limit, len(entries))} "
          f"of {len(entries)} entries")
    print(f"{'Time':<20} {'Key':<30} {'Purpose':<25} {'Result':<12} {'Caller'}")
    print("-" * 120)
    for e in entries[-limit:]:
        ts = e.get("timestamp", "?")[:19]
        key = e.get("key_name", "?")[:28]
        purpose = e.get("purpose", "?")[:23]
        result = e.get("result", "?")[:10]
        caller = e.get("caller", "?")[:35]
        print(f"{ts:<20} {key:<30} {purpose:<25} {result:<12} {caller}")
    return 0


def detect_anomalies():
    if not AUDIT_LOG.exists():
        print("⚪ No audit log yet")
        return 0

    entries = load_entries()
    if not entries:
        print("⚪ No entries to analyze")
        return 0

    alerts = []
    now = datetime.now()

    # 1. Rapid access: too many accesses in a short window by one caller
    caller_windows = defaultdict(list)
    for e in entries:
        ts = datetime.fromisoformat(e["timestamp"])
        caller_windows[e.get("caller", "unknown")].append(ts)

    for caller, timestamps in caller_windows.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            window = [t for t in timestamps[i:]
                      if (t - timestamps[i]) <= timedelta(
                          minutes=SUSPICIOUS_PATTERNS["rapid_access"]
                          ["window_minutes"])]
            if len(window) > SUSPICIOUS_PATTERNS["rapid_access"]["max_per_minute"]:
                alerts.append({"type": "rapid_access", "caller": caller,
                               "count": len(window),
                               "window": f"{SUSPICIOUS_PATTERNS['rapid_access']['window_minutes']}min"})
                break  # one alert per caller is enough

    # 2. Many distinct keys accessed by one caller within the window
    caller_keys = defaultdict(lambda: defaultdict(list))
    for e in entries:
        ts = datetime.fromisoformat(e["timestamp"])
        caller_keys[e.get("caller", "unknown")][e.get("key_name", "unknown")].append(ts)

    window_h = SUSPICIOUS_PATTERNS["multiple_keys"]["window_hours"]
    for caller, keys in caller_keys.items():
        unique_recent = [k for k, ts_list in keys.items()
                         if any((now - t) <= timedelta(hours=window_h)
                                for t in ts_list)]
        if len(unique_recent) > SUSPICIOUS_PATTERNS["multiple_keys"]["max_keys_per_hour"]:
            alerts.append({"type": "multiple_keys", "caller": caller,
                           "count": len(unique_recent)})

    # 3. Repeated failed reads by one caller
    caller_failed = defaultdict(list)
    for e in entries:
        if e.get("result") != "success":
            ts = datetime.fromisoformat(e["timestamp"])
            caller_failed[e.get("caller", "unknown")].append(ts)

    for caller, timestamps in caller_failed.items():
        recent = [t for t in timestamps
                  if (now - t) <= timedelta(
                      minutes=SUSPICIOUS_PATTERNS["failed_reads"]
                      ["window_minutes"])]
        if len(recent) >= SUSPICIOUS_PATTERNS["failed_reads"]["threshold"]:
            alerts.append({"type": "failed_reads", "caller": caller,
                           "count": len(recent)})

    # 4. Off-hours access (last 20 entries)
    off_hours = SUSPICIOUS_PATTERNS["off_hours"]["hours"]
    for e in entries[-20:]:
        ts = datetime.fromisoformat(e["timestamp"])
        if ts.hour in off_hours:
            alerts.append({"type": "off_hours", "caller": e.get("caller"),
                           "hour": ts.hour})

    # Deduplicate by type + caller
    unique_alerts, seen = [], set()
    for a in alerts:
        key = f"{a['type']}:{a.get('caller', '')}"
        if key not in seen:
            seen.add(key)
            unique_alerts.append(a)

    if unique_alerts:
        print(f"\n🚨 {len(unique_alerts)} ANOMALY DETECTED")
        for a in unique_alerts[:10]:
            print(f"   {a['type'].upper()}: caller={a.get('caller', '?')}, "
                  f"count={a.get('count', a.get('hour', '?'))}")
        return 1
    print("✅ No anomalies detected")
    return 0


def main(argv):
    global AUDIT_LOG
    AUDIT_LOG, argv = resolve_log_path(argv)

    if len(argv) < 2:
        print("Usage: audit-key-access.py [--log PATH] "
              "[log|read|report|anomalies]")
        return 1

    cmd = argv[1]
    if cmd == "log" and len(argv) >= 4:
        log_access(argv[2], argv[3], argv[4] if len(argv) > 4 else "unknown")
        print("✅ Logged")
    elif cmd == "read" and len(argv) >= 3:
        val = read_key(argv[2], argv[3] if len(argv) > 3 else "")
        if val:
            print(f"✅ Read {argv[2]} (logged; length {len(val)}, "
                  f"value not printed)")
        else:
            print(f"⚠️  {argv[2]} not found (logged as not_found)")
    elif cmd == "report":
        return show_report()
    elif cmd == "anomalies":
        return detect_anomalies()
    else:
        print(f"Unknown usage: {' '.join(argv[1:])}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
