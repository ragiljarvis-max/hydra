#!/bin/bash
# Parity harness: weightedlist.go + dnsNameCapacity (Go, reference) vs Goose port.
#
# Go side: dnstt/dnstt-client/lib (parseWeightedList, sampleWeighted,
# dnsNameCapacity). Vectors come from goose/dnstt/parity_select_ref_test.go,
# copied into the submodule only for the run. Goose side:
# goose/dnstt/select.goose + helpers.
#
# Usage: scripts/parity_select.sh   (exit 0 = all vectors identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_select_test.go"' EXIT

# 1) Go reference vectors.
cp "$HYDRA/goose/dnstt/parity_select_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_select_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParitySelect' -v -count=1 \
  > "$TMP/go_full.txt"

# 2) Turn VEC lines into expected output + Goose calls.
python3 - "$TMP" <<'PYEOF'
import re, sys
tmp = sys.argv[1]
vecs, expected = [], []
for l in open(f'{tmp}/go_full.txt'):
    m = re.search(r'VEC\|(.*)$', l)
    if not m:
        continue
    parts = m.group(1).strip().split('|')
    kind = parts[0]
    if kind == 'w':
        _, label, spec, expect = parts
        vecs.append(f'    wvec("{label}", "{spec}");')
        expected.append(f'w:{label}|{expect}')
    elif kind == 'c':
        _, label, domain, expect = parts
        vecs.append(f'    cvec("{label}", "{domain}");')
        expected.append(f'c:{label}|{expect}')
    elif kind == 's':
        _, label, weights, rnd, expect = parts
        vecs.append(f'    svec("{label}", "{weights}", "{rnd}");')
        expected.append(f's:{label}|{expect}')
if not vecs:
    print('no vectors emitted by Go test')
    sys.exit(1)
open(f'{tmp}/vecs.goose', 'w').write('fn main() {\n' + '\n'.join(vecs) + '\n}\n')
open(f'{tmp}/expected.txt', 'w').write('\n'.join(expected) + '\n')
print(len(vecs), 'vektor Go')
PYEOF

# 3) Goose side: select.goose (no export markers, no demo main) + helpers + vectors.
python3 - "$HYDRA" "$TMP" <<'PYEOF'
import re, sys
hydra, tmp = sys.argv[1], sys.argv[2]
src = open(f'{hydra}/goose/dnstt/select.goose').read()
src = re.sub(r'^export fn', 'fn', src, flags=re.M)
parts = src.split('fn main()')
assert len(parts) == 2, 'select.goose harus punya tepat satu demo main'
helpers = open(f'{hydra}/goose/dnstt/parity_select.goose').read()
vecs = open(f'{tmp}/vecs.goose').read()
open(f'{tmp}/combined.goose', 'w').write(parts[0] + '\n' + helpers + '\n' + vecs)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^[wcs]:' > "$TMP/goose.txt"

# 4) Diff.
python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
exp = [l.strip() for l in open(f'{tmp}/expected.txt') if l.strip()]
got = [l.strip() for l in open(f'{tmp}/goose.txt') if l.strip()]
if exp != got:
    print('PARITY GAGAL:', len(exp), 'expected vs', len(got), 'Goose')
    for i in range(max(len(exp), len(got))):
        a = exp[i] if i < len(exp) else '<missing>'
        b = got[i] if i < len(got) else '<missing>'
        if a != b:
            print(' GO:', a)
            print(' GS:', b)
    sys.exit(1)
print(f'=== PARITY IDENTIK — {len(exp)}/{len(exp)} vektor byte-per-byte ===')
PYEOF
