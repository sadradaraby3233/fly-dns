"""Convert DB-IP Country Lite CSV gzip to the Find Me country lookup asset."""
import csv
import gzip
import ipaddress
import struct
import sys
from collections import Counter

if len(sys.argv) != 3:
    raise SystemExit('usage: pack_geo.py original.csv.gz output.bin')
source, output = sys.argv[1:]
tables = {4: [], 6: []}
with gzip.open(source, 'rt', encoding='ascii', newline='') as f:
    for start, end, country in csv.reader(f):
        if country == 'ZZ':
            continue
        assert len(country) == 2 and country.isascii() and country.isalpha() and country.isupper()
        start, end = ipaddress.ip_address(start), ipaddress.ip_address(end)
        assert start.version == end.version and start <= end
        tables[start.version].append((start.packed, end.packed, country))
counts = Counter(c for t in tables.values() for _, _, c in t)
codes = sorted(counts)
assert len(codes) <= 255
indices = {c: i for i, c in enumerate(codes, 1)}
with open(output, 'wb') as f:
    f.write(b'FMC1' + bytes([len(codes)]) + ''.join(codes).encode('ascii'))
    for v, t in tables.items():
        t.sort()
        f.write(struct.pack('>I', len(t)))
        last_end = None
        for start, end, c in t:
            assert last_end is None or start > last_end, (start, end, c)
            f.write(start + end + bytes([indices[c]]))
            last_end = end
        print(f'IPv{v}: {len(t)} ranges')
print(f'{len(codes)} mapped country/territory codes')
