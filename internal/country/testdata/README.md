# Country test fixture

`GeoLite2-Country-Test.mmdb` is the sample country database published by MaxMind
in `maxmind/MaxMind-DB` (`test-data/GeoLite2-Country-Test.mmdb`), distributed under
the MIT and Apache-2.0 licenses (`LICENSE-MaxMind-DB` alongside this file). It is
only used by unit tests and is not a real geographic database.

Known entries used in tests:

| Address | Country ISO code |
|---|---|
| `2.125.160.216` | `GB` |
| `81.2.69.142` | `GB` |
| `67.43.156.0` | `BT` |
| `2001:218::1` | `JP` |

Addresses such as `1.1.1.1` have no `country` record in this fixture and return `""` (unknown).
