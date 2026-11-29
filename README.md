# kevgate-admit

[![ci](https://github.com/samiali38183/kevgate-admit/actions/workflows/ci.yml/badge.svg)](https://github.com/samiali38183/kevgate-admit/actions/workflows/ci.yml)
[![e2e-kind](https://github.com/samiali38183/kevgate-admit/actions/workflows/e2e-kind.yml/badge.svg)](https://github.com/samiali38183/kevgate-admit/actions/workflows/e2e-kind.yml)
[![security](https://github.com/samiali38183/kevgate-admit/actions/workflows/security.yml/badge.svg)](https://github.com/samiali38183/kevgate-admit/actions/workflows/security.yml)

KEVGate Admit helps a Kubernetes cluster decide whether to accept a workload based on vulnerability scan results it already has. This Go webhook looks up reports by image digest, which identifies specific image content, rather than by a tag that can change. It checks images on creation and newly introduced images on update. It doesn't scan images or verify signatures on the images themselves.

The [namespace policy](docs/POLICY.md) can reject an image for a finding on CISA's Known Exploited Vulnerabilities (KEV) list or above a risk limit. In audit mode, it accepts the request and warns about policy violations. You can require signed scan reports and verify a signed policy file; a failed policy reload leaves the previous policy in force. See the [threat model](docs/THREAT_MODEL.md) for what those checks trust and the [kind test transcripts](docs/E2E.md) for examples of allow, deny, audit warnings, and what happens when Kubernetes can't reach the webhook.

![Result of the kind cluster test: five demo workloads applied, three denied, one allowed and one admitted with a warning in audit mode, then the outage test showing that failurePolicy Fail rejects new Pods while the webhook is down and Ignore lets a Pod through that the policy would deny.](docs/img/hero-e2e.png)

*The kind demo uses synthetic scan reports. Separately, the [Trivy parser tests](internal/trivy/trivy_test.go) include a saved report from a real image scan. Neither is a production deployment.*

## Try it

```sh
go build -o bin/kevgate-admit ./cmd/kevgate-admit
bin/kevgate-admit serve --self-signed --self-signed-ca-out /tmp/ca.pem \
  --policy-file deploy/demo/policy.yaml \
  --kev-file deploy/demo/kev-demo.json \
  --evidence-dir deploy/demo/reports
```

`go test ./internal/app` runs the same server over real TLS against the demo fixtures. This is a deny it produces for a Deployment in a namespace with `denyKev: true` and `maxRisk: 40`:

```
kevgate-admit: request denied by policy (namespace "demo-enforce", scope "demo-enforce")
- [denyKev] registry.example.com/demo/kev-vulnerable@sha256:222222222222: 1 finding(s) in the CISA KEV catalog
    CVE-2021-44228   KEV  risk  87.5  log4j-core 2.14.1 (fixed 2.17.1)
- [maxRisk] registry.example.com/demo/kev-vulnerable@sha256:222222222222: 1 finding(s) above max risk 40.0 (highest 87.5)
    CVE-2021-44228   KEV  risk  87.5  log4j-core 2.14.1 (fixed 2.17.1)
```

## What was tested

- `go test -race` in CI with an 85% coverage floor, three fuzz targets (image references, Trivy reports, AdmissionReview decoding) at 30 s each, gosec, govulncheck, Trivy and gitleaks.
- The `e2e-kind` workflow installs the Helm chart on a kind cluster and asserts allow, deny and audit-warn outcomes, a `helm upgrade` that keeps the TLS Secret, and the outage behaviour above. `failurePolicy: Ignore` admits a Pod the policy would deny, so it is a bypass window and not a safe default.
- The `v0.1.0` image is on GHCR, signed with cosign (keyless) and attested with a CycloneDX SBOM; the verify command is in [docs/USAGE.md](docs/USAGE.md#published-image). The signature shows what built the image. The webhook does not check image signatures at admission.

## Design

- One `POST /validate` handler (`internal/admission/handler.go`) answers AdmissionReview v1 for CREATE and UPDATE; on UPDATE only images not present in the old object are judged (`internal/admission/decode.go`). Containers, initContainers and ephemeralContainers are all collected.
- Image references are parsed with an OCI-grammar parser that never resolves tags (`internal/imageref/imageref.go`). Only a `@sha256:`/`@sha512:` digest is looked up; a tag-only image is handled by the `requireDigest` and `requireEvidence` rules, not by contacting a registry.
- Evidence comes from a `Provider` keyed by digest (`internal/evidence/`): `DirProvider` reads Trivy JSON named `<algo>-<hex>.json` from `-evidence-dir` and rejects a report whose own digests name a different image; `HTTPProvider` optionally asks a kevgate service via `GET /queue?asset=<digest>`. With both set they form a chain (`internal/app/app.go`, `buildProvider`).
- KEV membership is a lookup in the CISA catalog JSON loaded from `-kev-file` (`internal/kev/kev.go`); `kevgate-admit kev-refresh` downloads it. Risk scoring is in `internal/risk/risk.go`, with optional EPSS from `-epss-file`.
- Policy, KEV, EPSS and the TLS certificate are polled for changes (`internal/reload/reload.go`, `internal/tlsutil/tlsutil.go`); a file that fails to parse or verify keeps the previous version in place. With `-policy-public-key-file`, `<policy>.sig` must verify at start and on every reload (`internal/evsign/evsign.go`).
- Signed reports: with `-evidence-public-key-file`, `<report>.json.sig` is checked and the result recorded; a policy with `requireSignedEvidence` treats an unverified report as missing evidence (`internal/policy/eval.go`, `findings`).
- Two separate fail controls: `-fail-mode closed|open` decides what the webhook returns when a lookup errors or the handler panics (deny, or allow with a warning); the chart's `failurePolicy` decides what the API server does when the webhook is unreachable. Defaults are `closed` and `Fail`.
- Per-request guards: body limit, eval and lookup timeouts, and a bounded number of in-flight lookups across all requests (`internal/admission/handler.go`).
- TLS: `-self-signed` generates an in-memory ECDSA P-256 certificate for local use; otherwise the serving pair is read from files and reloaded. The Helm chart (`deploy/helm/kevgate-admit/templates/webhook.yaml`) supports `tls.mode` `helm` (chart-generated CA, Secret reused on upgrade via `lookup`), `certManager` or `existingSecret`, and excludes its own namespace and `excludedNamespaces` from the webhook.
- Metrics, `/healthz` and `/readyz` are served on a separate plain-HTTP listener (`internal/metrics/metrics.go`, `internal/app/app.go`).

## Limits

It does not scan images, does not verify image signatures (Kyverno `verifyImages` and the Sigstore policy-controller do that), and has no multi-replica or production design. The KEV catalog file is unsigned. The cert-manager TLS mode and the signed-policy path are not covered by the kind run. Everything runs in kind and Go tests; nothing here has been deployed to a production cluster. The full list is in [docs/USAGE.md](docs/USAGE.md#limitations).

The optional KEVGate HTTP evidence provider does not return a scan timestamp or a detached report signature. `maxEvidenceAge` alone does not enforce freshness for HTTP evidence, and `requireSignedEvidence` treats HTTP results as missing evidence. Use signed local reports with a report timestamp when both checks are required.

## Docs

[Usage and flags](docs/USAGE.md), [policy reference](docs/POLICY.md), [design notes](docs/DESIGN.md), [threat model](docs/THREAT_MODEL.md), [kind transcripts](docs/E2E.md), [changelog](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).
