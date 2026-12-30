# ASN test fixture

`GeoLite2-ASN-Test.mmdb` is the sample ASN database published by MaxMind in
`maxmind/MaxMind-DB` (`test-data/GeoLite2-ASN-Test.mmdb`), distributed under the
MIT and Apache-2.0 licenses (`LICENSE-MaxMind-DB` alongside this file). It is
only used by unit tests and is not a real routing table.

Known entries used in tests:

| Network / address | ASN |
|---|---|
| `1.128.0.0/16` (`1.128.0.1`) | `1221` |
| `89.160.20.128` | `29518` |
| `2001:0:180::/43` (`2001:0:180::1`) | `1221` |

Addresses such as `1.1.1.1` are not in this fixture and return `0` (unknown).
