#!/usr/bin/env bash
# Every change to the revocation list or the ban set is recorded in the audit
# journal, in the same critical section as the change (CLAUDE.md invariant 39).
#
# WHAT THIS CATCHES
#
# The journal is the one record of a revocation by jti, of a ban or lift of a
# person, and of every lift at all: the event stream files only an agent's
# history and the store forgets what has expired. A new path that revoked,
# banned or lifted without appending to the journal would leave an action
# with no record of who did it while every test of the existing paths passed.
# A path is a function that calls the list's mutators, so it is found by
# reading the source, never from a list here.
#
# HOW THE SUBJECTS ARE FOUND
#
# Every non-test Go file under cmd/ and internal/, so a list changed from
# another package (a peer's mirrored revocation, a new command) is judged too.
# A function that calls `.Revs.Add(` or
# `.Revs.Lift(` must, on a later line of the same function and outside a
# comment, call `.appendAudit(`, and must take `.storeMu.Lock()` on an earlier
# line, so the record and the change are one step against a compaction
# (internal/api/store.go). The list taken into a variable of its own
# (`x := s.Revs`), handed to another function (`helper(s.Revs)`) or returned is
# a finding too, because a mutator called through it would be invisible here:
# the list is reached as `<server>.Revs.<method>(` and in no other way. Finding no mutator call at all is "measured nothing",
# never OK.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import re, sys, pathlib

SRCS = sorted(p for root in ("cmd", "internal") for p in pathlib.Path(root).rglob("*.go")
              if not p.name.endswith("_test.go"))
if not any(p.parts[:2] == ("internal", "api") for p in SRCS):
    print("no non-test .go file exists under internal/api, so this gate measured nothing.")
    sys.exit(1)

mutator = re.compile(r"\.Revs\.(Add|AddScoped|Lift)\(")
# A mutator taken as a method value (`add := s.Revs.Add`) changes the list
# through a name this gate cannot follow, so it is refused like an alias.
methodValue = re.compile(r"\.Revs\.(Add|AddScoped|Lift)\b(?!\s*\()")
# Every use of the list but a method call on it, and but the one assignment
# that gives a server its list.
escape = re.compile(r"\.Revs\b(?!\s*\.)(?!\s*=[^=])")
subjects, bad = 0, []
for src in SRCS:
    lines = src.read_text().split("\n")
    funcs, current = [], None
    for i, line in enumerate(lines, 1):
        m = re.match(r"^func (?:\([^)]*\) )?([A-Za-z_][A-Za-z0-9_]*)", line)
        if m:
            current = {"name": m.group(1), "lock": None, "changes": [], "audits": []}
            funcs.append(current)
            continue
        if current is None:
            continue
        code = line.split("//", 1)[0]
        if escape.search(code):
            bad.append(f"{src}:{i}: {current['name']} takes the revocation list into a variable of its own "
                       "or hands it on, so a change made through it cannot be judged here")
        if methodValue.search(code):
            bad.append(f"{src}:{i}: {current['name']} takes a mutator of the revocation list as a method value, "
                       "so a change made through it cannot be judged here")
        if ".storeMu.Lock()" in code and current["lock"] is None:
            current["lock"] = i
        if mutator.search(code):
            current["changes"].append(i)
        if ".appendAudit(" in code:
            current["audits"].append(i)
    for f in funcs:
        for i in f["changes"]:
            subjects += 1
            if not any(a > i for a in f["audits"]):
                bad.append(f"{src}:{i}: {f['name']} changes the revocation list and never records it in the audit journal after")
            if f["lock"] is None or f["lock"] > i:
                bad.append(f"{src}:{i}: {f['name']} changes the revocation list outside storeMu, so its record and "
                           "the change are not one step against a compaction")

if subjects == 0:
    print("no function under internal/api changes the revocation list, so this gate measured nothing.")
    sys.exit(1)
if bad:
    print("\n".join(bad))
    sys.exit(1)
print(f"audit: {subjects} change(s) to the revocation list, each recorded in the same step")
PY
