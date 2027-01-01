# Challenge page appearance packs

The built-in challenge page (`-challenge`) renders three states: the visitor
working on the puzzle, the check passing, and the check giving up. Each state
has its own illustration, its own accent colour and its own line of copy, and
the card moves between them in place — no reload, no second page.

Everything a deployment can change without touching the binary lives in an
**appearance pack**: a directory of files you point `-challenge-brand-dir` at.

```bash
blink serve -challenge -challenge-key-file /etc/blink/challenge.key \
  -challenge-brand-dir /etc/blink/brand
```

```bash
blink brand init /etc/blink/brand     # writes a working pack to edit
blink brand lint /etc/blink/brand     # validates the pack offline (exit 1 if bad)
blink brand preview /etc/blink/brand  # three states on http://127.0.0.1:19140
```

`blink brand init` writes `brand.yaml`, `override.css` and the three built-in
illustrations, so the pack it produces already renders and can be edited one
file at a time. `blink brand preview` runs the real handler on loopback with a
throwaway signing key, adds a Working / Done / Fail switch plus a button that
performs a genuine proof of work, and prints what it loaded.

## What the three states look like

The states below come from the example pack in [`examples/brand/wink-sakura`](../examples/brand/wink-sakura): a capybara in three poses, a sakura palette, one line of footer credit.

| Working | Passed | Failed |
| --- | --- | --- |
| <img src="../assets/screenshots/challenge-working.png" width="200" alt="Working state"> | <img src="../assets/screenshots/challenge-passed.png" width="200" alt="Passed state"> | <img src="../assets/screenshots/challenge-failed.png" width="200" alt="Failed state"> |

The illustration is swapped on one `<img>` and the accent colour follows `body[data-phase]`, so a pack that overrides only the custom properties re-colours all three states without touching layout.

## Offline check with `blink brand lint`

`blink brand lint <dir>` runs the exact same loader and validator that `blink serve` and `SIGHUP` run, without starting a server, reading a signing key or binding a socket. Use it in a deploy script or CI step before copying a pack into place and reloading blink:

```bash
blink brand lint /srv/blink/brand-candidate            # human-readable summary
blink brand lint /srv/blink/brand-candidate -json      # one JSON object on stdout
```

It checks `brand.yaml` (known keys, theme, languages, copy keys, URL schemes and control characters), `override.css` (size and sequences that could break out of `<style>`), image files (magic bytes, dimensions and size) and symlink/`..` paths that resolve outside the pack directory. Missing optional files are fine: a directory with only `override.css` still passes.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | The pack loaded cleanly (`-h` also exits `0`). |
| `1` | The pack failed validation or the directory could not be read. With `-json`, stdout still holds valid JSON with `ok: false` and an `error` message, while the human-readable error goes to stderr. |
| `2` | Usage error (missing or extra positional argument, unknown flag, or unknown `blink brand` subcommand). Nothing is written to stdout in JSON mode. |

On a valid pack `-json` prints `ok`, the symlink-resolved `dir`, `theme` (empty string when the pack leaves it to the server), `lang` (empty string for browser language negotiation), the sorted list of custom `images` (`working`, `done`, `fail`), `override_css_bytes` and `copy_overrides` (language to overridden key count).

## Directory layout

Every file is optional. A directory holding only `override.css` is a valid pack
that recolours the built-in page; an empty directory is a valid pack that
changes nothing.

| File | Purpose | Limit |
| --- | --- | --- |
| `brand.yaml` | theme, labels, footer, contact link, copy overrides | 32 KiB |
| `override.css` | stylesheet appended after the theme | 64 KiB |
| `working.webp` / `.png` | illustration while the puzzle is being solved | 512 KiB, 16–1024 px per side |
| `done.webp` / `.png` | illustration once the visitor is through | 512 KiB, 16–1024 px per side |
| `fail.webp` / `.png` | illustration when the check gave up | 512 KiB, 16–1024 px per side |

The built-in illustrations ship at 384×384 and are displayed at 168 px (128 px
on narrow screens), so a pack's own art can be anywhere in the same range — a
square 384 works well.

`working`/`done`/`fail` are independent: supply one and the other two fall back
to the illustrations compiled into the binary. When both `working.webp` and
`working.png` exist, the WebP wins.

## brand.yaml

```yaml
theme: capybara                 # capybara (default) or clean
lang: en                        # en or zh-CN; empty follows the browser
site_name: "example.org"        # label above the card; empty uses the Host
footer_text: "blink-gate"       # small line under the card
footer_by: "Made by JinhanTian" # second, smaller line — a credit
footer_by_url: "https://github.com/tianjinhan"   # https: only; links footer_by
contact_url: "mailto:ops@example.org"   # https: or mailto: only
contact_label: "Write to us"
hide_mascot: false              # keep the palette, drop the illustration
strings:
  en:
    heading: "One quick check"
    explain_body: "We run this to keep scrapers out. Nothing about you is read or stored."
  zh-CN:
    heading: "先做一次快速检查"
```

Unknown keys are refused, not ignored: `brand.yaml` is decoded strictly so a
typo fails the load instead of silently doing nothing.

Copy keys available under `strings.<lang>`:

`title`, `heading`, `lead`, `starting`, `verifying`, `retrying`, `manual_hint`,
`retry`, `passed`, `quiz_toggle`, `quiz_heading`, `quiz_lead`, `quiz_label`,
`quiz_submit`, `err_wrong`, `err_too_fast`, `err_expired`, `err_bad_token`,
`err_rate`, `explain_title`, `explain_body`, `contact`, `cookie_blocked`.

`cookie_blocked` is the message shown by the cookie pre-check when a browser has
cookies turned off (or drops the test cookie): the page stops in `fail` without
running proof of work or calling `/challenge/verify`, and its retry button
reloads the page once cookies are enabled.

`footer_text` is one line, `footer_by` is the smaller line under it: a credit
that stays plain text unless `footer_by_url` (https only) is set, in which case
it becomes a link with `rel="noopener noreferrer"`.

`lang` pins the language for the pack instead of following each visitor's
`Accept-Language`: a pack that ships English copy should not flip to Chinese
because one reader has a Chinese browser. Precedence is
`-challenge-lang` → `lang` in the pack → the browser's header.

Languages are `en` and `zh-CN` (the page speaks those two). A pack that defines
only `zh-CN` also covers a forced `zh` variant. Text is always rendered escaped
and is capped at 400 characters per line.

## override.css

The stylesheet is inlined into the page inside `<style nonce=…>`, after the
theme, so it can override anything the theme sets. Both built-in themes are
written entirely in custom properties, which is the smallest thing to change:

```css
:root {
  --bg1: #fff7f9;  --bg2: #ffe3ec;  --card: #fffdfd;
  --ink: #4a2f36;  --muted: #9c7080;
  --accent: #d9749a;  --accent-strong: #b8517a;
  --track: #f7dde6; --border: rgba(184, 81, 122, 0.14);
}
body[data-phase="done"] { --accent: #6fa06a; }
body[data-phase="fail"] { --accent: #c2606a; }
```

`body[data-phase]` carries `working`, `done` or `fail`, so per-state rules need
no JavaScript on your side. A stylesheet that contains `</style`, `<script` or
`<!--` is refused — those are the only ways it could escape the element it is
inlined into.

## Was it picked up?

Illustrations are served from `/challenge/brand/<file>` with a `?v=` query
holding the first 12 hex digits of the file's SHA-256. Replace the file and the
page links a different URL, which is why the response can safely be
`Cache-Control: public, max-age=31536000, immutable`: there is no window where a
visitor keeps yesterday's picture. A URL without a matching `v` is served
`no-cache` instead. The same applies to the built-in illustrations, which live
under `/challenge/art/`.

`SIGHUP` re-reads the pack along with the policy. Reload is all-or-nothing: if
any file fails validation the previous pack keeps serving and the refusal is
logged with the reason —

```
challenge brand reload refused, the pack in force is unchanged: brand: override.css contains "</style", which cannot be inlined into the page
```

The startup and reload lines name what is in force, so an operator can tell a
theme edit apart from a stale deploy:

```
challenge brand pack: /etc/blink/brand (images: working.webp, done.webp, fail.webp; override.css: 541 bytes); SIGHUP reloads it
```

## Safety rules

- The pack directory is resolved with symlinks followed; a file that resolves
  outside it (a symlink to `/etc/shadow`) is refused.
- Images are checked by magic bytes, not by extension, and their dimensions are
  read from the header without decoding pixels — a 40 MB PNG or a decompression
  bomb is refused before it reaches a visitor. PNG and WebP only; no SVG, so no
  script in an image.
- Copy is rendered with `html/template` escaping; `contact_url` accepts only
  `https:` and `mailto:`.
- The page keeps its strict CSP (`default-src 'none'`), with images allowed from
  the same origin and `data:`. External stylesheets, fonts and scripts stay
  blocked, which means a pack cannot pull in third-party assets even by adding
  a `url(…)` to its CSS.

## Language

The page picks `zh-CN` when the browser asks for Chinese and `en` otherwise,
now honouring q values: `en;q=0.9, zh-CN;q=0.8` gets English even though Chinese
comes first in the string, and `zh;q=0` means "not Chinese, please". Force one
language for the whole site with `-challenge-lang zh-CN` (or `en`, or `auto` to
go back to the header), or pin it in the pack with `lang:` — the flag wins.

## Worked example

[`examples/brand/wink-sakura/`](../examples/brand/wink-sakura/) is a complete
pack: the same full-body capybara in a sakura palette, three replaced
illustrations, `lang: en`, English copy for every key, and a footer that reads
`blink-gate` over `Made by JinhanTian`.

```bash
blink brand preview examples/brand/wink-sakura
```
