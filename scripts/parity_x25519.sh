#!/bin/bash
# Parity harness: X25519 (Go golang.org/x/crypto/curve25519, reference) vs
# Goose port (goose/crypto/x25519.goose).
# Usage: scripts/parity_x25519.sh   (exit 0 = all vectors identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_x25519_test.go"' EXIT

cp "$HYDRA/goose/crypto/parity_x25519_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_x25519_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParityX25519' -v -count=1 \
  > "$TMP/go_full.txt"

python3 - "$TMP" <<'PYEOF'
import re, sys
tmp = sys.argv[1]
calls, expected = [], []
for l in open(f'{tmp}/go_full.txt'):
    m = re.search(r'VEC\|(.*)$', l)
    if not m:
        continue
    p = m.group(1).strip().split('|')
    if p[0] != 'x':
        continue
    _, label, scalar, point, expect = p
    calls.append(f'    xvec("{label}", "{scalar}", "{point}");')
    expected.append(f'x:{label}|{expect}')
if not calls:
    print('no vectors emitted by Go test')
    sys.exit(1)
open(f'{tmp}/vecs.goose', 'w').write('fn main() {\n' + '\n'.join(calls) + '\n}\n')
open(f'{tmp}/expected.txt', 'w').write('\n'.join(expected) + '\n')
print(len(calls), 'vektor Go')
PYEOF

python3 - "$HYDRA" "$TMP" <<'PYEOF'
import re, sys
hydra, tmp = sys.argv[1], sys.argv[2]
src = open(f'{hydra}/goose/crypto/x25519.goose').read()
src = re.sub(r'^export fn', 'fn', src, flags=re.M)
parts = src.split('fn main()')
assert len(parts) == 2, 'x25519.goose harus punya tepat satu demo main'
helpers = open(f'{hydra}/goose/crypto/parity_x25519.goose').read()
vecs = open(f'{tmp}/vecs.goose').read()
open(f'{tmp}/combined.goose', 'w').write(parts[0] + '\n' + helpers + '\n' + vecs)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^x:' > "$TMP/goose2.txt" || true

python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
exp = [l.strip() for l in open(f'{tmp}/expected.txt') if l.strip()]
got = [l.strip() for l in open(f'{tmp}/goose2.txt') if l.strip()]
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
