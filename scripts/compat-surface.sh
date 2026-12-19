#!/usr/bin/env bash
# The compatibility surface compat/1.0.json promises is present in the code,
# and COMPATIBILITY.md names every entry of it.
#
# WHY: vouchryx is at 1.0, and a 1.0 is a promise about a surface. estate-gates
# C19 asks whether the manifest and this gate exist and CI runs it; this file
# asks whether the promise still holds. Same shape as wardryx's gate, with one
# difference: COMPATIBILITY.md is prose written for an operator, so instead of
# being rendered from the manifest it must NAME every frozen entry (as a
# whole word; a route by its path), which keeps the two from drifting apart.
#
# CHECKS: for every kind under `frozen`, every name appears as a quoted literal
# ("name", 'name' or `name`), or as the leading field of a Go struct tag
# ("name,omitempty"), in a non-test .go file under the paths `where[kind]`
# names. A comment mentioning it does not count.
#
# REFUSES TO PASS ON: an absent or non-JSON manifest, the wrong schema, no
# kinds, a kind with no names, no `where` or a `where` path that is not there,
# a missing doc: each is "measured nothing", exit 1.
#
# DOES NOT CHECK: that the code does what the name says, or that something
# unlisted is not part of the surface. Behaviour is the tests' job.
set -uo pipefail
cd "${COMPAT_ROOT:-$(git rev-parse --show-toplevel)}" || exit 1

python3 - <<'PY'
import json, pathlib, re, sys

MANIFEST = pathlib.Path("compat/1.0.json")
SCHEMA = "taipanbox.dev/compat/v1"

def nothing(why):
    print(f"FAIL: {why}, so this check measured nothing.")
    sys.exit(1)

if not MANIFEST.is_file():
    nothing(f"{MANIFEST} is not there")
try:
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
except json.JSONDecodeError as e:
    nothing(f"{MANIFEST} is not JSON ({e})")
if m.get("schema") != SCHEMA:
    nothing(f"{MANIFEST} carries schema {m.get('schema')!r}, not {SCHEMA!r}")
frozen = m.get("frozen") or {}
where = m.get("where") or {}
if not frozen:
    nothing(f"{MANIFEST} freezes nothing")
doc_path = pathlib.Path(m.get("doc") or "COMPATIBILITY.md")
if not doc_path.is_file():
    nothing(f"{doc_path} is not there")
doc = doc_path.read_text(encoding="utf-8")

def sources(paths):
    out = []
    for p in paths:
        p = pathlib.Path(p)
        if not p.exists():
            nothing(f"where path {p} is not there")
        files = [p] if p.is_file() else sorted(p.rglob("*.go"))
        for f in files:
            if f.name.endswith("_test.go"):
                continue
            text = f.read_text(encoding="utf-8")
            # Drop // comments so a name only in a comment does not count.
            text = re.sub(r"(?m)^\s*//.*$", "", text)
            out.append(text)
    return "\n".join(out)

fails = []
checked = 0
for kind in sorted(frozen):
    names = frozen[kind]
    if not names:
        nothing(f"kind {kind!r} lists no names")
    paths = where.get(kind)
    if not paths:
        nothing(f"kind {kind!r} has no where")
    code = sources(paths)
    for name in names:
        checked += 1
        q = re.escape(name)
        if not re.search(rf"[\"'`]{q}(?:[\"'`]|,)", code):
            fails.append(f"{kind}: {name!r} is not in {', '.join(paths)}")
        token = name.split(" ", 1)[1] if kind == "http.routes" else name
        if not re.search(rf"(?<![\w+/-]){re.escape(token)}(?![\w+-])", doc):
            fails.append(f"{kind}: {doc_path} does not name `{token}`")

if fails:
    for f in fails:
        print(f"FAIL: {f}")
    print(f"compat-surface: {len(fails)} of {checked} frozen entries broken.")
    sys.exit(1)
print(f"compat-surface: {checked} frozen entries in {len(frozen)} kinds, all in the code and named in {doc_path}.")
PY
