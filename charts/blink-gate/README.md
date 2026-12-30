# blink-gate Helm chart

Deploys `blink-gate` as a standalone Deployment and ClusterIP Service that your nginx or Ingress controller queries with `auth_request`. For an in-pod sidecar layout next to nginx, see `examples/k8s/`.

## Install from GHCR (OCI)

Charts are published to GHCR as OCI artifacts (no `helm repo add` step):

```bash
helm install blink-gate oci://ghcr.io/tianjinhan/charts/blink-gate \
  --namespace blink-gate --create-namespace \
  --version 0.1.1
```

With `image.tag` left empty the chart uses its `appVersion` (`edge`), which is rebuilt on every push to `main`: fine for a first look, not for production. Set `image.tag` to a release tag (the `Image` workflow publishes `v0.6.0` and later, plus every `sha-<short>`), and pin the exact chart `--version`. Verify the image signature before you trust it:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/tianjinhan/blink-gate/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/tianjinhan/blink-gate:edge
```

## Install from a checkout

```bash
helm upgrade --install blink-gate ./charts/blink-gate \
  --namespace blink-gate --create-namespace \
  -f my-values.yaml
```

## Values worth knowing

| Key | Default | What it does |
|---|---|---|
| `policy` / `policyConfigMap` | shadow policy / `""` | Inline `policy.yaml` or an existing ConfigMap with a `policy.yaml` key |
| `packs` | `{}` | Extra `.yaml` rule-pack files mounted in `/etc/blink/packs` and loaded with `-packs-dir` |
| `trustedProxies` | loopbacks | CIDRs allowed to send `X-Real-IP` / `X-Forwarded-For`; set this to your nginx / Ingress CIDRs |
| `challenge.enabled` | `false` | Passes `-challenge` and mounts the HMAC key at `/var/run/secrets/blink/challenge-key` |
| `challenge.existingSecret` | `""` | Name of a pre-created Secret (`challenge.secretKey`, default `challenge-key`) |
| `challenge.key` | `""` | Inline key if you do not use `existingSecret` (never put real keys in git) |
| `challenge.extraArgs` | `[]` | Extra `blink serve` flags (`-challenge-bits`, `-cookie-bind`, etc.) |
| `verifiers.configMapName` | `""` | Existing ConfigMap with `verifiers.json`; mounted as a directory so kubelet's symlink swap and `-verifiers-poll` work together |
| `networkPolicy.enabled` | `false` | Restrict `/check` ingress to pods matching `networkPolicy.fromLabels` |
| `service.port` | `9100` | ClusterIP port serving `/check`, `/challenge`, `/healthz` |

With `challenge.enabled=true`, either `challenge.existingSecret` or `challenge.key` must be set. The chart refuses to render otherwise, and never generates a random key at render time — a random value would rotate on every `helm upgrade` and invalidate every pass cookie your visitors already hold.

To create a pre-shared key Secret once (base64 or hex, 32+ bytes):

```bash
kubectl -n blink-gate create secret generic blink-challenge \
  --from-literal=challenge-key="$(openssl rand -base64 48)"
```

Then install with `--set challenge.enabled=true --set challenge.existingSecret=blink-challenge`.

Remember to route `/challenge` on nginx to the blink-gate service with `auth_request off` (see `examples/docker/nginx.conf` or `examples/k8s/` for a complete proxy block). A 401 from `/check` only becomes a passable challenge when `/challenge` is reachable.
