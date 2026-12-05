# key-access-audit-log

An audit trail for credential access in an agent workspace: who read
which key, when, for what purpose — and whether the pattern looks wrong.

Unattended agents read API keys and wallet credentials all day. When
something goes wrong, the questions are always the same: which keys were
touched, by what, how often, and did anything about it look off *before*
the damage? This tool is the access-accountability layer that answers
them: a JSONL audit log of every key read, a report view, and an anomaly
detector over the access patterns.

## ⚠️ Read this first: the `read` mode handles live values

`read` exists so calling code can fetch a credential from the
environment **and have the access logged in the same step**. It returns
the live value to its in-process caller — that is its job.

The guarantee is about everything *around* that value:

- **No mode ever prints a credential value** — `read` on the CLI prints
  the key name and the value's length only.
- **The audit log never stores a value, or any fragment of one** — no
  prefixes, no suffixes. An entry records the key *name*, a hash of the
  name, the purpose, the result, the caller, and (on success) the
  value's length.
- `log`, `report` and `anomalies` handle names and metadata only.

This property is verified by the shipped tests: a sentinel value is
read through the tool and then hunted for, in full and in part, in the
log file and in every mode's output (`python3 test_audit.py`).

## Quick start

```bash
# record an access your own code performed
python3 audit-key-access.py log OPENAI_API_KEY "nightly summary" success

# read a key from the environment (access is logged automatically)
python3 audit-key-access.py read OPENAI_API_KEY "nightly summary"

# inspect
python3 audit-key-access.py report       # last 50 accesses
python3 audit-key-access.py anomalies    # exit 1 if a pattern fires

python3 test_audit.py                    # offline tests incl. the no-leak property
```

Log location: `--log PATH` before the mode, else `$KEY_AUDIT_LOG`,
else `./logs/key-access-audit.jsonl`. Each line is one JSON entry:
timestamp, key name, purpose, result (`success` / `not_found` / …),
caller (file:function:line, via frame inspection), pid/ppid, user, and
a truncated SHA-256 of the key *name* for grouping.

## Anomaly patterns

| Pattern | Fires when |
|---|---|
| `rapid_access` | one caller makes >10 accesses inside 5 minutes |
| `multiple_keys` | one caller touches >20 distinct keys inside 1 hour |
| `failed_reads` | one caller racks up ≥5 non-success results inside 10 minutes |
| `off_hours` | an access lands in 00:00–06:00 local (last 20 entries) |

Thresholds are defaults, not doctrine: override any of them with a
JSON file at `$KEY_AUDIT_CONFIG` (same shape as the defaults in the
source; partial overrides merge).

## Where this sits

- Encryption at rest answers "what if the file leaks?"
- Content scanning answers "did a secret land somewhere it shouldn't?"
- **This answers "who touched which key, when — and did it look wrong?"**

Different layer, deliberately small: it watches access, it does not
store, scan, or move credentials.

## Limits

- It logs accesses that go through it (or that callers honestly record
  with `log`). A process that reads the environment directly leaves no
  trace here — this is an audit trail, not an enforcement boundary.
- Caller identification is frame inspection: useful for "which script",
  not a security identity. A determined caller can lie about its name.
- Off-hours are local-clock and will flag legitimate night jobs until
  you tune the window to your operation.
- Stdlib-only Python 3.10+, no dependencies, no network calls.

## License

MIT — see `LICENSE`.
