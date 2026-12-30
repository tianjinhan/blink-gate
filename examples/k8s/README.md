# Kubernetes sidecar example (nginx + blink-gate)

Runs blink-gate as a **sidecar container in the same Pod** as your reverse proxy
or web server. Both containers share the pod's loopback interface, so nginx
reaches blink at `127.0.0.1:9100` with no cross-pod network hop, and blink does
not need to trust `X-Real-IP` from other pods.

## Layout

- `00-namespace.yaml` — `blink-gate-demo` namespace.
- `10-policy-configmap.yaml` — `policy.yaml` mounted into the sidecar.
- `20-nginx-configmap.yaml` — nginx `auth_request` config (listens on 8080 as non-root).
- `30-deployment.yaml` — two-container Pod (blink sidecar + nginx-unprivileged).
- `40-service.yaml` — ClusterIP Service in front of the nginx containers.
- `50-html-configmap.yaml` — demo `index.html` and `robots.txt`.

## Deploy

Official multi-arch images (`linux/amd64` and `linux/arm64`) are published to GHCR.
`30-deployment.yaml` references `ghcr.io/tianjinhan/blink-gate:edge`, which is
built and cosign-signed from `main` on every push. For production, pin a release
tag once one carrying these manifests is published (for example `:v0.6.0`), or
build and push your own image from the root `Dockerfile`:

```sh
docker build -t your-registry.example.com/blink-gate:custom -f Dockerfile .
docker push your-registry.example.com/blink-gate:custom
```

Every official image is signed keyless with cosign. To verify a tag before
deploying it (cosign v3):

```sh
cosign verify \
  --certificate-identity-regexp '^https://github.com/tianjinhan/blink-gate/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/tianjinhan/blink-gate:edge
```

Create the HMAC signing key Secret (never commit key material to this repo),
then apply the manifests:

```sh
kubectl apply -f examples/k8s/00-namespace.yaml
kubectl -n blink-gate-demo create secret generic blink-challenge-key \
  --from-literal=challenge-key="$(openssl rand -hex 32)"

kubectl apply -f examples/k8s/
kubectl -n blink-gate-demo port-forward service/web-with-blink 8080:80
```

In a second terminal:

```sh
curl -i http://127.0.0.1:8080/                              # 200 (shadow mode never blocks)
kubectl -n blink-gate-demo logs deployment/web-with-blink -c blink
```

Because `10-policy-configmap.yaml` starts in `mode: shadow`, every response is
200 while you inspect the JSONL decision log (`action` vs `shadow_action`).

## Switching to enforce and using rule packs

1. Edit `10-policy-configmap.yaml` (`mode: enforce`) and apply.
2. Roll the pods so the sidecar picks up the new policy (or `kill -HUP 1` against
   the blink process — note PID 1 in distroless is blink itself since it is the
   container entrypoint):

   ```sh
   kubectl -n blink-gate-demo rollout restart deployment/web-with-blink
   ```

3. To layer rule packs from a separate ConfigMap without touching the base
   policy:
   - Add another key/file in `10-policy-configmap.yaml` (or a second ConfigMap),
     mount it at `/etc/blink/packs`, and add `- -packs-dir=/etc/blink/packs` to
     the blink container args.
   - Keep rule names unique across base and pack files (or identical if repeated).

## Limits (read before production use)

- **External proxy in front of the Pod**: nginx inside the Pod sees the node /
  ingress IP as `$remote_addr`. Forward the real client IP to blink only if your
  ingress sets a trustworthy `X-Forwarded-For` and you pass that ingress network
  in `-trusted-proxies` (and have nginx pass `X-Real-IP` from the real client
  header instead of `$remote_addr`). With the shipped config, `$remote_addr`
  inside the Pod is used as the check IP — accurate for local port-forward tests,
  not for pods behind an external load balancer.
- **Fail mode**: if the blink sidecar is still starting, nginx `auth_request`
  returns 500 and nginx serves its 500 error page (`try_files` is skipped on
  non-401/403 auth errors). Gate ingress readiness on Pod readiness probes
  (already configured) and keep replicas >= 2.
- **Image tag**: `:edge` tracks `main` and moves as new commits land. For a
  stable deployment pin an immutable release tag (`vX.Y.Z`) and verify its
  cosign signature as shown above.
- Manifests are validated for YAML syntax and tested in Go (policy compilation
  and HTTP behavior of the nginx `auth_request` contract), but were not applied
  to a live Kubernetes cluster in the author's environment.
