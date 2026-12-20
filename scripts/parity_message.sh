#!/bin/bash
# Parity harness: DNS message parser (dnstt/dns Go, reference) vs Goose port
# (goose/dnstt/message.goose + hydra_dns.goose).
# Usage: scripts/parity_message.sh   (exit 0 = all vectors identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_message_test.go"' EXIT

cp "$HYDRA/goose/dnstt/parity_message_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_message_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParityMessage' -v -count=1 \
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
    if kind == 'm':
        label, msghex = p[1], p[2]
        calls.append(f'    mvec("{label}", "{msghex}");')
        if p[3] == 'ERR':
            expected.append(f'm:{label}|ERR')
        else:
            expected.append(f'm:{label}|' + '|'.join(p[3:]))
    elif kind == 'q':
        _, label, idx, namehex, typ, cls = p
        expected.append(f'q:{label}:{idx}|{namehex}|{typ}|{cls}')
    elif kind == 'r':
        _, label, sec, idx, namehex, typ, cls, ttl, rdata = p
        expected.append(f'r:{label}:{sec}:{idx}|{namehex}|{typ}|{cls}|{ttl}|{rdata}')
if not calls:
    print('no vectors emitted by Go test')
    sys.exit(1)
open(f'{tmp}/vecs.goose', 'w').write('fn main() {\n' + '\n'.join(calls) + '\n}\n')
open(f'{tmp}/expected.txt', 'w').write('\n'.join(expected) + '\n')
print(len(calls), 'pesan Go,', len(expected), 'baris expected')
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

out = mod(f'{hydra}/goose/dnstt/hydra_dns.goose') + '\n'
out += mod(f'{hydra}/goose/dnstt/message.goose') + '\n'
out += open(f'{hydra}/goose/dnstt/parity_message.goose').read() + '\n'
out += open(f'{tmp}/vecs.goose').read()
open(f'{tmp}/combined.goose', 'w').write(out)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^[mqr]:' > "$TMP/goose2.txt" || true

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
            print(' GO:', a[:200])
            print(' GS:', b[:200])
    sys.exit(1)
print(f'=== PARITY IDENTIK — {len(exp)}/{len(exp)} baris byte-per-byte ===')
PYEOF
