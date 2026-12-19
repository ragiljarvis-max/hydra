#!/bin/bash
# Parity harness: DNSTT client framing (Go, reference) vs Goose port — byte-for-byte.
#
# The Go side is dnstt/dnstt-client/lib/dns.go: send() builds the DNS query from
# a payload packet and dnsResponsePayload() extracts the TXT payload from a
# response. The vectors are emitted by goose/dnstt/parity_client_ref_test.go,
# copied into the submodule only for the duration of the run (the submodule is
# not modified). The Goose side runs goose/dnstt/client.goose + hydra_dns.goose.
#
# Usage: scripts/parity_client.sh   (exit 0 = all vectors identical)
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_test.go"' EXIT

# 1) Go reference: emit VEC|... lines.
cp "$HYDRA/goose/dnstt/parity_client_ref_test.go" \
   "$HYDRA/dnstt/dnstt-client/lib/zz_goose_parity_test.go"
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dnstt-client/lib/ -run 'TestGooseParityClientFraming' -v -count=1 \
  > "$TMP/go_full.txt"

# 2) Turn VEC lines into expected output + Goose harness calls.
python3 - "$TMP" <<'PYEOF'
import re, sys
tmp = sys.argv[1]
vecs, expected = [], []
for l in open(f'{tmp}/go_full.txt'):
    m = re.search(r'VEC\|(.*)$', l)
    if not m:
        continue
    parts = m.group(1).strip().split('|')
    if parts[0] == 'q':
        _, label, cid, payload, domain, edns, vid, pad, expect = parts
        vecs.append(f'    qvec("{label}", "{cid}", "{payload}", "{domain}", {edns}, {vid}, "{pad}");')
        expected.append(f'q:{label}|' + ('ERR' if expect == 'ERR' else expect))
    elif parts[0] == 'r':
        _, label, domain, wire, expect = parts
        vecs.append(f'    rvec("{label}", "{domain}", "{wire}");')
        expected.append(f'r:{label}|' + ('ERR' if expect == 'ERR' else expect))
    elif parts[0] == 'p':
        _, label, stream, count, pkts = parts
        vecs.append(f'    pvec("{label}", "{stream}");')
        plist = pkts.split(',') if count != '0' else []
        assert len(plist) == int(count), (label, count, plist)
        for i, pkt in enumerate(plist):
            expected.append(f'p:{label}:{i}|{pkt}')
if not vecs:
    print('no vectors emitted by Go test')
    sys.exit(1)
open(f'{tmp}/vecs.goose', 'w').write('fn main() {\n' + '\n'.join(vecs) + '\n}\n')
open(f'{tmp}/expected.txt', 'w').write('\n'.join(expected) + '\n')
print(len(vecs), 'vektor Go')
PYEOF

# 3) Goose side: concat modules (strip demo mains and export markers) + helpers + vectors.
python3 - "$HYDRA" "$TMP" <<'PYEOF'
import re, sys
hydra, tmp = sys.argv[1], sys.argv[2]

def mod(path):
    src = open(path).read()
    src = re.sub(r'^export fn', 'fn', src, flags=re.M)
    parts = src.split('fn main()')
    assert len(parts) == 2, f'{path} harus punya tepat satu demo main'
    return parts[0]

dns_src = mod(f'{hydra}/goose/dnstt/hydra_dns.goose')
cl_src = mod(f'{hydra}/goose/dnstt/client.goose')
helpers = open(f'{hydra}/goose/dnstt/parity_client.goose').read()
vecs = open(f'{tmp}/vecs.goose').read()
open(f'{tmp}/combined.goose', 'w').write(dns_src + '\n' + cl_src + '\n' + helpers + '\n' + vecs)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null | grep -E '^(q|r|p):' > "$TMP/goose.txt"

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
