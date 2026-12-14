#!/bin/bash
# Parity harness: dnstt (Go, referensi) vs Goose port — byte-for-byte.
# Dipakai sebelum release: parity gagal = port Goose menyimpang dari wire dnstt.
set -euo pipefail
HYDRA="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$HOME/projects/goose/build/goose}"
GOROOT_BIN="${GOROOT_BIN:-$HOME/.local/go/bin}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1) Sisi Go: golden test mencetak "hex|name" untuk 8 nama + "query|hex".
#    Normalisasi ke (name, hex): baris query = ('query', hex).
cd "$HYDRA/dnstt"
PATH="$PATH:$GOROOT_BIN" go test ./dns/ -run 'TestGolden' -v -count=1 > "$TMP/go_full.txt"
python3 - "$TMP" <<'PYEOF'
import re, sys
tmp = sys.argv[1]
out = []
for l in open(f'{tmp}/go_full.txt'):
    m = re.search(r'([0-9a-f]+)\|(\S+)$', l) or re.search(r'\bquery\|([0-9a-f]+)', l)
    if m:
        hexpart, name = (m.group(1), m.group(2)) if m.lastindex == 2 else (m.group(1), 'query')
        out.append(f'{name}|{hexpart}')
with open(f'{tmp}/go_norm.txt', 'w') as f:
    for line in out: f.write(line + '\n')
print(len(out), 'vektor Go')
PYEOF

# 2) Sisi Goose: gabung modul (buang demo main-nya) + harness, cetak "name|hex".
python3 - "$HYDRA" "$TMP" <<'PYEOF'
import re, sys
hydra, tmp = sys.argv[1], sys.argv[2]
src = open(f'{hydra}/goose/dnstt/hydra_dns.goose').read()
src = re.sub(r'^export fn', 'fn', src, flags=re.M)
parts = src.split('fn main()')
assert len(parts) == 2, 'hydra_dns.goose harus punya tepat satu demo main'
parity = open(f'{hydra}/goose/dnstt/parity.goose').read()
ph, pmain = parity.split('fn main()', 1)
open(f'{tmp}/combined.goose', 'w').write(parts[0] + '\n' + ph + 'fn main()' + pmain)
PYEOF
"$GOOSE_BIN" run "$TMP/combined.goose" 2>/dev/null > "$TMP/goose_namefirst.txt"

# 3) Bandingkan (Go sudah dinormalisasi ke name|hex).
python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
go = [l.strip() for l in open(f'{tmp}/go_norm.txt') if '|' in l]
gs = [l.strip() for l in open(f'{tmp}/goose_namefirst.txt') if '|' in l]
if go != gs:
    print('PARITY GAGAL:', len(go), 'vs', len(gs), 'vektor')
    for a, b in zip(go, gs):
        if a != b: print(' GO:', a, '\n GS:', b)
    sys.exit(1)
print(f'=== PARITY IDENTIK — {len(go)}/{len(go)} vektor byte-per-byte ===')
PYEOF
