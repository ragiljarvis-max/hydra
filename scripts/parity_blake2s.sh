#!/bin/bash
# Parity harness: BLAKE2s-256 + HMAC-BLAKE2s + Noise HKDF
# (Go x/crypto/blake2s + crypto/hmac, reference) vs Goose port
# (goose/crypto/blake2s.goose).
# Usage: scripts/parity_blake2s.sh   (exit 0 = all vectors identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_blake2s_test.go"' EXIT

cp "$HYDRA/goose/crypto/parity_blake2s_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_blake2s_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParityBlake2s' -v -count=1 \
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
    kind = p[0]
    if kind == 'b':
        _, label, data, digest = p
        calls.append(f'    bvec("{label}", "{data}");')
        expected.append(f'b:{label}|{digest}')
    elif kind == 'm':
        _, label, key, msg, mac = p
        calls.append(f'    mvec("{label}", "{key}", "{msg}");')
        expected.append(f'm:{label}|{mac}')
    elif kind == 'h':
        _, label, ck, ikm, n, expect = p
        calls.append(f'    hvec("{label}", "{ck}", "{ikm}", {n});')
        expected.append(f'h:{label}|{expect}')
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
src = open(f'{hydra}/goose/crypto/blake2s.goose').read()
src = re.sub(r'^export fn', 'fn', src, flags=re.M)
parts = src.split('fn main()')
assert len(parts) == 2, 'blake2s.goose harus punya tepat satu demo main'
helpers = open(f'{hydra}/goose/crypto/parity_blake2s.goose').read()
vecs = open(f'{tmp}/vecs.goose').read()
open(f'{tmp}/combined.goose', 'w').write(parts[0] + '\n' + helpers + '\n' + vecs)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^[bmh]:' > "$TMP/goose2.txt" || true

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
