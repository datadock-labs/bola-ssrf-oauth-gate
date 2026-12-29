# Changelog

All notable changes to `@datadock-labs/bola-ssrf-oauth-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS API security engine (`src/core/`) implementing all 14 deterministic rules (`AUTH-001`..`AUTH-014`) across Express, Fastify, Next.js, NestJS, FastAPI, Django, Flask, Spring Boot, Go Gin/Echo, and ASP.NET Core.
- Coverage for OWASP API1 BOLA/IDOR, API3 Mass Assignment, API7 SSRF & Cloud Metadata, JWT verification/algorithm confusion/secrets, OAuth 2.1 deprecated flows & PKCE S256, wildcard CORS+credentials, Open Redirect, state-changing GET, and CSRF/cookie security.
- SARIF 2.1.0, RFC 4180 CRLF CSV (CWE-1236 safe), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown reporters.
- GitHub Marketplace Action (`node24`, `bin/action-entry.mjs`) and standalone CLI (`bin/cli.mjs`).
- Cross-platform `node:test` test suite covering all 14 rules, negative/false-positive guards, CLI E2E, Action E2E, and hygiene invariants.
