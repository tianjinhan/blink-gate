# wink-sakura

An example appearance pack for the built-in challenge page: the same capybara
in a sakura palette, with three 256×256 WebP illustrations replacing the ones
in the binary.

```
blink brand preview examples/brand/wink-sakura     # three states, local only
blink serve -challenge -challenge-brand-dir examples/brand/wink-sakura ...
```

- `brand.yaml` — theme, labels, footer, contact link, copy overrides
- `override.css` — colours layered over the `capybara` theme
- `working.webp`, `done.webp`, `fail.webp` — the three states

The full format is documented in [`docs/challenge-brand.md`](../../../docs/challenge-brand.md).
