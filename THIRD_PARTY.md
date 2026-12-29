# Third-party material

## Map data

`plus/map.json.gz` holds country outlines and US state lines made from **Natural Earth** 1:50m data.
Natural Earth is in the public domain: <https://www.naturalearthdata.com/about/terms-of-use/>

If that file is missing, the app downloads Natural Earth 1:110m land shapes from
<https://github.com/nvkelso/natural-earth-vector>.

## Used at run time, not included

PySide6 (Qt for Python) is used under the LGPL/GPL. The Windows builds, if made, bundle it.
Flags and the server list are downloaded from Surfshark while the app runs.

## Trademarks

Surfshark is a trademark of its owner. WireGuard is a registered trademark of Jason A. Donenfeld.
This project is not affiliated with or endorsed by either.
