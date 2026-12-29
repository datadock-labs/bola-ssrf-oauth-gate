# BOLA / IDOR, SSRF & OAuth 2.1 / JWT Security Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) auditing **OWASP API1:2023 (BOLA/IDOR)**, **OWASP API3:2023 (Mass Assignment)**, **OWASP API7:2023 (SSRF)**, **OAuth 2.1 / PKCE (RFC 9700)**, **JWT (RFC 8725)**, **CORS**, **Open Redirect**, and **CSRF** across **Express, Fastify, Next.js, NestJS, FastAPI, Django, Flask, Spring Boot, Go Gin/Echo, and ASP.NET Core**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`AUTH-001`..`AUTH-014`)**
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: BOLA, SSRF & OAuth 2.1 Security Gate

on:
  pull_request:

jobs:
  api-auth-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/bola-ssrf-oauth-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: auth-security.sarif
          csv-file: auth-security.csv
          json-file: auth-security.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: auth-security.sarif
```

## Standalone CLI Usage

```bash
node bin/cli.mjs scan ./src
node bin/cli.mjs scan . --strict --sarif results.sarif --csv results.csv --json-file results.json
node bin/cli.mjs rules --json
```

## Rules (`AUTH-001`..`AUTH-014`)

| Rule ID | Family | Severity | Standard | Summary |
| --- | --- | --- | --- | --- |
| `AUTH-001` | `bola-idor` | `error` | OWASP API1 / CWE-639 | Direct DB lookup/delete by request `:id` without user/owner/tenant predicate. |
| `AUTH-002` | `ssrf` | `error` | OWASP API7 / CWE-918 | Unvalidated user URL passed to outbound HTTP client without allowlist or private-IP guard. |
| `AUTH-003` | `ssrf` | `error` | OWASP API7 / CWE-918 | Cloud metadata endpoint (`169.254.169.254` / `metadata.google.internal`) or unrestricted redirect follow. |
| `AUTH-004` | `jwt` | `error` | CWE-347 / RFC 8725 | `jwt.decode()` / `verify_signature=False` / `parseClaimsJwt()` used without cryptographic verification. |
| `AUTH-005` | `jwt` | `error` | CWE-327 / RFC 8725 | JWT `algorithms: ['none']`, missing explicit `algorithms` allowlist, or mixed HS/RS key confusion. |
| `AUTH-006` | `jwt` | `warning` | CWE-613 / RFC 8725 | Disabled expiration/issuer/audience check or `jwt.verify()` missing `issuer`/`audience`. |
| `AUTH-007` | `jwt` | `error` | CWE-798 | Weak or hardcoded JWT signing secret. |
| `AUTH-008` | `oauth21` | `error` | OAuth 2.1 / RFC 9700 | Deprecated Implicit (`response_type=token`) or ROPC (`grant_type=password`) flow. |
| `AUTH-009` | `oauth21` | `error` | OAuth 2.1 / RFC 7636 | OAuth PKCE disabled, using `plain`, or omitted (`S256` required on `response_type=code`). |
| `AUTH-010` | `cors-session` | `error` | CWE-942 | Wildcard `Access-Control-Allow-Origin: *` combined with `credentials: true`. |
| `AUTH-011` | `bola-idor` | `error` | OWASP API3 / CWE-915 | Mass assignment passing raw `req.body` directly into `.create()`/`.update()`/`Object.assign()`. |
| `AUTH-012` | `redirect` | `error` | CWE-601 | Open redirect passing unvalidated query/body target to `res.redirect()`/`NextResponse.redirect()`. |
| `AUTH-013` | `csrf-session` | `warning` | CWE-352 | State-changing HTTP `GET` route performing mutations. |
| `AUTH-014` | `csrf-session` | `error` | CWE-352 / CWE-614 | Disabled CSRF protection or insecure auth/session cookie flags (`httpOnly: false`, `secure: false`). |

## Privacy & Security

Runs 100% locally inside your runner with zero outbound network egress and zero telemetry. Privacy policy: [https://datadock-labs.github.io/privacy/github-bola-ssrf-oauth-gate.html](https://datadock-labs.github.io/privacy/github-bola-ssrf-oauth-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
