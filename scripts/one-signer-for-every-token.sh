#!/usr/bin/env bash
# Every token this service issues is signed through internal/signer (CLAUDE.md
# invariant 27).
#
# WHAT THIS CATCHES
#
# In VOUCHRYX_SIGNER=keyryx the only key that may sign is the working key Keyryx
# certified, and it may sign only while that certification is valid. Both rules
# live in internal/signer. A token signed anywhere else, by a direct call to the
# library's signer or to a private copy of one, bypasses both, and every test of
# the signer would still pass. So the signing calls are found by reading the
# source, never from a list here.
#
# HOW THE CALLS ARE FOUND
#
# Every non-test .go file under internal/ and cmd/, except internal/signer (the
# one place allowed to sign), internal/demo and cmd/vouchryx-demo (they mint the
# demo identity provider's tokens, which are not this service's), and
# internal/keyryxtest (a fake custody that signs Keyryx's own statements, for the
# tests only). A call to
# delegation.SignES256, to signAccessToken or to ecdsa.Sign anywhere else is a
# finding. Finding no signing call through internal/api at all is "measured
# nothing", never OK.
#
# AND THE SIGNED REVOCATION LIST IS NOT A TOKEN (invariant 37)
#
# The signed list (GET /v1/revocations.jws) is signed through internal/signer
# too, by the same key, so a list and a token must never be one shape. Inside
# internal/api, signer.JWS is called only by signOrRefuse (every token) and by
# signList (the list), signList passes delegation.RevocationListTyp, a header
# no verifier of a token accepts, and nothing but the route's own handler
# (revocationsSigned) calls signList: a grant that signed its token through
# signList would mint something a token verifier refuses and a list verifier
# accepts. With signList gone this rule says it measured nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import pathlib, re, sys

EXEMPT = ("internal/signer/", "internal/demo/", "cmd/vouchryx-demo/", "internal/keyryxtest/")
FORBIDDEN = re.compile(r"(?<!func )\b(?:delegation\.SignES256|signAccessToken|ecdsa\.Sign)\(")
SIGNER_CALL = re.compile(r"\.signOrRefuse\(")

files = sorted(
    p for root in ("internal", "cmd")
    for p in pathlib.Path(root).rglob("*.go")
    if not p.name.endswith("_test.go") and not str(p).startswith(EXEMPT)
)
if not files:
    print("no non-test .go file outside the exempt packages, so this gate measured nothing.")
    sys.exit(1)

bad, calls = [], 0
for p in files:
    for i, line in enumerate(p.read_text().split("\n"), 1):
        code = line.split("//", 1)[0]
        if FORBIDDEN.search(code):
            bad.append(f"{p}:{i}: a token is signed outside internal/signer")
        if p.parent.as_posix() == "internal/api" and SIGNER_CALL.search(code):
            calls += 1

JWS_ALLOWED = {"signOrRefuse", "signList"}
jws_calls, list_typ, list_callers = 0, None, []
for p in sorted(pathlib.Path("internal/api").glob("*.go")):
    if p.name.endswith("_test.go"):
        continue
    current = None
    for i, line in enumerate(p.read_text().split("\n"), 1):
        m = re.match(r"^func (?:\([^)]*\) )?([A-Za-z_][A-Za-z0-9_]*)", line)
        if m:
            current = m.group(1)
            continue
        code = line.split("//", 1)[0]
        if "signer.JWS(" in code:
            jws_calls += 1
            if current not in JWS_ALLOWED:
                bad.append(f"{p}:{i}: {current} calls signer.JWS; only signOrRefuse and signList may")
            if current == "signList":
                list_typ = "delegation.RevocationListTyp" in code
        if ".signList(" in code:
            list_callers.append((p, i, current))
if list_typ is None:
    print("no signList calls signer.JWS under internal/api, so the signed-list rule measured nothing.")
    sys.exit(1)
if not list_typ:
    bad.append("internal/api: signList signs without delegation.RevocationListTyp, so a list could be read as a token")
if not list_callers:
    print("nothing under internal/api calls signList, so the signed-list rule measured nothing.")
    sys.exit(1)
for p, i, fn in list_callers:
    if fn != "revocationsSigned":
        bad.append(f"{p}:{i}: {fn} signs through signList; only the signed list's route may")

if bad:
    print("\n".join(bad))
    sys.exit(1)
if calls == 0:
    print("no signing call goes through internal/api's signer, so this gate measured nothing.")
    sys.exit(1)
print(f"one signer: {calls} signing call(s) through internal/signer, none outside it; the signed list signed apart, as a list")
PY
