# TrustFlow verifier service

Small HTTP service that:

- Verifies Cosign signatures and CycloneDX attestations for an image digest.
- Aggregates Trivy Operator `VulnerabilityReport` data by workload labels.

## Endpoints

- `GET /verify?image=<image@sha256:...>`
- `GET /vulns?namespace=<ns>&kind=<Kind>&name=<Name>`
- `GET /vulns/details?namespace=<ns>&kind=<Kind>&name=<Name>&severity=<CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN>`
- `GET /healthz`

## Build

```bash
docker build -t ghcr.io/amirmahdy/trustflow-verifier:latest .
```

Set `COSIGN_OIDC_ISSUER` and `COSIGN_CERT_IDENTITY_REGEXP` in the deployment to match the signing identity.
