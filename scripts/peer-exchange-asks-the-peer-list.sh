#!/usr/bin/env bash
# A peer's agent token is exchanged only after the peer's own signed list was
# asked, and every read of a peer's list is a read that mirrors (CLAUDE.md
# invariant 36).
#
# WHAT THIS CATCHES
#
# A peer site revokes its agent and this site must stop taking that agent's
# token. Two edits would make that false while every test of the list itself
# passed:
#
#   1. A path that spends a peer assertion's jti (`.PeerReplay.CheckAndRemember(`)
#      without asking `.peerListRefusal(` on an EARLIER line of the same
#      function: a revoked peer token is exchanged, or a refused one is burnt
#      for its holder, depending on which of the two moved.
#   2. A read of a peer's signed file (`.ReadSignedFile(`) that does not hand
#      what it found to `.mirrorPeerRevocations(`: the list is held, the token
#      the peer revoked is refused here, but the agent's own tokens issued by
#      THIS site keep working.
#
# HOW THE SUBJECTS ARE FOUND
#
# Every non-test .go file under internal/ and cmd/, outside internal/peerlist
# (which defines ReadSignedFile). Rule 1's subjects are the functions under
# internal/api that spend a peer jti; rule 2's are every function that reads a
# peer's file, which must be ReadPeerLists in internal/api and must mirror on a
# later line. Finding no subject for either rule is "measured nothing", never OK.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import pathlib, re, sys

FUNC = re.compile(r"^func (?:\([^)]*\) )?([A-Za-z_][A-Za-z0-9_]*)")
files = sorted(
    p for root in ("internal", "cmd")
    for p in pathlib.Path(root).rglob("*.go")
    if not p.name.endswith("_test.go") and not p.as_posix().startswith("internal/peerlist/")
)
if not files:
    print("no non-test .go file under internal or cmd, so this gate measured nothing.")
    sys.exit(1)

bad, spends, reads = [], 0, 0
for p in files:
    current, asked, read_at = None, False, None
    def close(fn, read_at):
        if read_at is not None:
            bad.append(f"{p}:{read_at}: {fn} reads a peer's signed list and never mirrors what it found")
    for i, line in enumerate(p.read_text().split("\n"), 1):
        m = FUNC.match(line)
        if m:
            close(current, read_at)
            current, asked, read_at = m.group(1), False, None
            continue
        code = line.split("//", 1)[0]
        if ".peerListRefusal(" in code:
            asked = True
        if ".PeerReplay.CheckAndRemember(" in code:
            spends += 1
            if p.parent.as_posix() != "internal/api":
                bad.append(f"{p}:{i}: a peer jti is spent outside internal/api")
            elif not asked:
                bad.append(f"{p}:{i}: {current} spends a peer jti without asking the peer's list first")
        if ".ReadSignedFile(" in code:
            reads += 1
            if p.as_posix() != "internal/api/peerrevocations.go" or current != "ReadPeerLists":
                bad.append(f"{p}:{i}: {current} reads a peer's signed list; only ReadPeerLists may")
            read_at = i
        if ".mirrorPeerRevocations(" in code and read_at is not None:
            read_at = None
    close(current, read_at)

if spends == 0:
    print("nothing under internal/api spends a peer assertion's jti, so the ask-first rule measured nothing.")
    sys.exit(1)
if reads == 0:
    print("nothing reads a peer's signed list, so the read-mirrors rule measured nothing.")
    sys.exit(1)
if bad:
    print("\n".join(bad))
    sys.exit(1)
print(f"peer lists: {spends} peer jti spend(s), each after the peer's list; {reads} read(s), each mirrored")
PY
