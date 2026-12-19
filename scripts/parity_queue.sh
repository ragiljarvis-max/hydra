#!/bin/bash
# Parity harness: turbotunnel QueuePacketConn (Go, reference) vs Goose port.
#
# Go side: dnstt/turbotunnel/queuepacketconn.go + remotemap.go driven by
# goose/dnstt/parity_queue_ref_test.go. Goose side: goose/dnstt/queue.goose.
# Usage: scripts/parity_queue.sh   (exit 0 = all ops identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_queue_test.go"' EXIT

# 1) Go reference trace.
cp "$HYDRA/goose/dnstt/parity_queue_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_queue_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParityQueue' -v -count=1 \
  > "$TMP/go_full.txt"

# 2) Turn ops into Goose calls + expected output lines.
python3 - "$TMP" <<'PYEOF'
import re, sys
tmp = sys.argv[1]
ops, expected = [], []
for l in open(f'{tmp}/go_full.txt'):
    m = re.search(r'VEC\|(.*)$', l)
    if not m:
        continue
    p = m.group(1).strip().split('|')
    kind = p[0]
    if kind == 'write':
        _, label, addr, data, retlen = p
        ops.append(f'    write_op("{label}", {addr}, "{data}");')
        expected.append(f'write:{label}|{retlen}')
    elif kind == 'out':
        _, label, addr, val = p
        ops.append(f'    out_op("{label}", {addr});')
        expected.append(f'out:{label}|{val}')
    elif kind == 'stash':
        _, label, addr, data, ok = p
        ops.append(f'    stash_op("{label}", {addr}, "{data}");')
        expected.append(f'stash:{label}|{ok}')
    elif kind == 'unstash':
        _, label, addr, val = p
        ops.append(f'    unstash_op("{label}", {addr});')
        expected.append(f'unstash:{label}|{val}')
    elif kind == 'incoming':
        _, label, addr, data = p
        ops.append(f'    in_op("{label}", {addr}, "{data}");')
    elif kind == 'read':
        _, label, data, addrid = p
        ops.append(f'    read_op("{label}");')
        expected.append(f'read:{label}|{data}|{addrid}')
if not ops:
    print('no ops emitted by Go test')
    sys.exit(1)
body = 'fn main() {\n    hydra_tt_reset();\n' + '\n'.join(ops) + '\n}\n'
open(f'{tmp}/ops.goose', 'w').write(body)
open(f'{tmp}/expected.txt', 'w').write('\n'.join(expected) + '\n')
print(len(ops), 'operasi Go,', len(expected), 'hasil terverifikasi')
PYEOF

# 3) Goose side.
python3 - "$HYDRA" "$TMP" <<'PYEOF'
import re, sys
hydra, tmp = sys.argv[1], sys.argv[2]
src = open(f'{hydra}/goose/dnstt/queue.goose').read()
src = re.sub(r'^export fn', 'fn', src, flags=re.M)
parts = src.split('fn main()')
assert len(parts) == 2, 'queue.goose harus punya tepat satu demo main'
helpers = open(f'{hydra}/goose/dnstt/parity_queue.goose').read()
ops = open(f'{tmp}/ops.goose').read()
open(f'{tmp}/combined.goose', 'w').write(parts[0] + '\n' + helpers + '\n' + ops)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^(write|out|stash|unstash|read):' > "$TMP/goose.txt"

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
print(f'=== PARITY IDENTIK — {len(exp)}/{len(exp)} hasil operasi byte-per-byte ===')
PYEOF
