#!/bin/bash
# Parity harness: Noise NK handshake + transport (flynn/noise via Go, reference)
# vs Goose port (goose/noise/noise.goose + crypto modules).
# Usage: scripts/parity_noise.sh   (exit 0 = all vectors identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_noise_test.go"' EXIT

cp "$HYDRA/goose/noise/parity_noise_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_noise_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParityNoise' -v -count=1 \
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
    if kind == 'h':
        _, label, spub, ceph, seph, msg1, msg2, k1, k2 = p
        calls.append(f'    hvec("{label}", "{spub}", "{ceph}", "{msg2}");')
        expected.append(f'h:{label}|OK|{msg1}|{k1}|{k2}')
    elif kind == 'e':
        _, label, d, inhex, outhex = p
        calls.append(f'    evec("{label}", "{d}", "{inhex}");')
        expected.append(f'e:{label}|{d}|{outhex}')
    elif kind == 'f':
        _, label, spub, ceph, msg2, expect = p
        calls.append(f'    fvec("{label}", "{spub}", "{ceph}", "{msg2}");')
        expected.append(f'f:{label}|{expect}')
if not calls:
    print('no vectors emitted by Go test')
    sys.exit(1)
open(f'{tmp}/vecs.goose', 'w').write('fn main() {\n' + '\n'.join(calls) + '\n}\n')
open(f'{tmp}/expected.txt', 'w').write('\n'.join(expected) + '\n')
print(len(calls), 'vektor Go,', len(expected), 'baris expected')
PYEOF

python3 - "$HYDRA" "$TMP" <<'PYEOF'
import re, sys
hydra, tmp = sys.argv[1], sys.argv[2]

def mod(path):
    src = open(path).read()
    src = re.sub(r'^export fn', 'fn', src, flags=re.M)
    parts = src.split('fn main()')
    assert len(parts) == 2, f'{path} harus punya tepat satu demo main'
    return parts[0]

out = ''
for p in ['goose/crypto/x25519.goose', 'goose/crypto/aead.goose',
          'goose/crypto/blake2s.goose', 'goose/noise/noise.goose']:
    out += mod(f'{hydra}/{p}') + '\n'
out += open(f'{hydra}/goose/noise/parity_noise.goose').read() + '\n'
out += open(f'{tmp}/vecs.goose').read()
open(f'{tmp}/combined.goose', 'w').write(out)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^[hef]:' > "$TMP/goose2.txt" || true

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
