export const RULES = Object.freeze([
  Object.freeze({
    id: 'AUTH-001',
    family: 'bola-idor',
    title: 'BOLA / IDOR: Direct Object Lookup Without Ownership or Tenant Check',
    defaultSeverity: 'error',
    standard: 'OWASP API1:2023 / CWE-639',
    description:
      'Detects route/controller handlers passing request path/query IDs directly into database lookup or deletion calls without an ownership, user, or tenant predicate.',
    recommendation:
      'Scope every object lookup/mutation by authenticated principal or tenant (e.g. where: { id, userId: req.user.id }) or enforce explicit object-level authorization.',
  }),
  Object.freeze({
    id: 'AUTH-002',
    family: 'ssrf',
    title: 'SSRF: Unvalidated User-Controlled URL in Outbound HTTP Request',
    defaultSeverity: 'error',
    standard: 'OWASP API7:2023 / CWE-918',
    description:
      'Detects outbound HTTP requests (fetch, axios, requests, httpx, http.Get, WebClient, HttpClient) taking user-controlled URLs without host allowlist or private-IP blocking.',
    recommendation:
      'Parse the URL strictly, enforce https: scheme, validate against an explicit hostname allowlist, and block private/loopback/link-local (169.254.0.0/16) IP ranges after DNS resolution.',
  }),
  Object.freeze({
    id: 'AUTH-003',
    family: 'ssrf',
    title: 'SSRF: Cloud Metadata Target or Unrestricted Redirect Following',
    defaultSeverity: 'error',
    standard: 'OWASP API7:2023 / CWE-918',
    description:
      'Detects hardcoded cloud metadata endpoints (169.254.169.254, metadata.google.internal) in outbound fetches or redirect-following enabled on user-controlled outbound requests.',
    recommendation:
      'Block access to link-local metadata endpoints (169.254.169.254 / fd00:ec2::254) and disable automatic HTTP redirects (redirect: "manual" / allow_redirects=False) on user-supplied URLs.',
  }),
  Object.freeze({
    id: 'AUTH-004',
    family: 'jwt',
    title: 'JWT Decoded Without Cryptographic Signature Verification',
    defaultSeverity: 'error',
    standard: 'CWE-347 / RFC 8725',
    description:
      'Detects jwt.decode(), jose.decodeJwt(), verify_signature=False, or JJWT parseClaimsJwt() used in authentication logic without verifying the cryptographic signature.',
    recommendation:
      'Always verify JWT signatures using jwt.verify() / jwtVerify() / parseSignedClaims() with a trusted key before trusting any claims.',
  }),
  Object.freeze({
    id: 'AUTH-005',
    family: 'jwt',
    title: 'JWT Algorithm Confusion ("none", Missing Allowlist, or Mixed HS/RS)',
    defaultSeverity: 'error',
    standard: 'CWE-327 / RFC 8725',
    description:
      'Detects JWT verification allowing alg="none", omitting an explicit algorithms allowlist, or mixing symmetric (HS*) and asymmetric (RS*/ES*) algorithms.',
    recommendation:
      'Pass an explicit single-family algorithms allowlist (e.g. algorithms: ["RS256"] or ["EdDSA"]) to every JWT verify call and reject "none".',
  }),
  Object.freeze({
    id: 'AUTH-006',
    family: 'jwt',
    title: 'JWT Verification Missing Expiration, Issuer, or Audience Checks',
    defaultSeverity: 'warning',
    standard: 'CWE-613 / RFC 8725',
    description:
      'Detects JWT verification disabling expiration/issuer/audience checks (ignoreExpiration: true, verify_exp: False, ValidateLifetime=false) or omitting issuer/audience options.',
    recommendation:
      'Enforce expiration validation and explicitly verify both issuer (iss) and audience (aud) claims on every JWT.',
  }),
  Object.freeze({
    id: 'AUTH-007',
    family: 'jwt',
    title: 'Weak or Hardcoded JWT Signing Secret',
    defaultSeverity: 'error',
    standard: 'CWE-798 / RFC 8725',
    description:
      'Detects hardcoded or low-entropy literal secrets passed to jwt.sign/verify/encode, SymmetricSecurityKey, Keys.hmacShaKeyFor, or JWT_SECRET assignments.',
    recommendation:
      'Load high-entropy (>= 256-bit) signing keys or asymmetric JWKS private/public keys from a secrets manager or runtime environment variables.',
  }),
  Object.freeze({
    id: 'AUTH-008',
    family: 'oauth21',
    title: 'Deprecated OAuth 2.0 Implicit (response_type=token) or ROPC (grant_type=password)',
    defaultSeverity: 'error',
    standard: 'OAuth 2.1 / RFC 9700',
    description:
      'Detects deprecated OAuth 2.0 Implicit Grant (response_type=token) and Resource Owner Password Credentials (grant_type=password) flows prohibited by OAuth 2.1.',
    recommendation:
      'Migrate to OAuth 2.1 Authorization Code Flow with PKCE (S256) for user sign-in or Client Credentials for machine-to-machine auth.',
  }),
  Object.freeze({
    id: 'AUTH-009',
    family: 'oauth21',
    title: 'OAuth 2.1 PKCE Missing or Using Insecure "plain" Method',
    defaultSeverity: 'error',
    standard: 'OAuth 2.1 / RFC 7636',
    description:
      'Detects OAuth authorization requests disabling PKCE, using code_challenge_method=plain, or omitting code_challenge_method=S256 on response_type=code flows.',
    recommendation:
      'Require PKCE with code_challenge_method=S256 on all OAuth 2.1 authorization code requests.',
  }),
  Object.freeze({
    id: 'AUTH-010',
    family: 'cors-session',
    title: 'Wildcard CORS Origin Combined With Credentials Enabled',
    defaultSeverity: 'error',
    standard: 'CWE-942 / OWASP API8:2023',
    description:
      'Detects Access-Control-Allow-Origin: * (or origin: "*", allow_origins=["*"], AllowAnyOrigin()) paired with credentials: true, exposing authenticated responses cross-origin.',
    recommendation:
      'Replace wildcard origins with an explicit allowlist of trusted origins whenever credentials/cookies are permitted.',
  }),
  Object.freeze({
    id: 'AUTH-011',
    family: 'bola-idor',
    title: 'Mass Assignment: Unfiltered Request Body Passed Directly to ORM Write',
    defaultSeverity: 'error',
    standard: 'OWASP API3:2023 / CWE-915',
    description:
      'Detects raw req.body / request.data / request.json passed directly into ORM .create(), .update(), or Object.assign(), allowing attackers to overwrite privileged fields (role, isAdmin, balance).',
    recommendation:
      'Validate payloads against a strict schema (Zod/Pydantic/DTO) and explicitly pick allowed fields before persisting.',
  }),
  Object.freeze({
    id: 'AUTH-012',
    family: 'redirect',
    title: 'Open Redirect From Unvalidated Request Input',
    defaultSeverity: 'error',
    standard: 'CWE-601',
    description:
      'Detects HTTP redirect responses built directly from req.query / req.body / searchParams / request.args / c.Query without validating relative-path or host allowlists.',
    recommendation:
      'Validate redirect targets against an allowlist of trusted hosts or require strict same-origin relative paths (starts with single / and not //).',
  }),
  Object.freeze({
    id: 'AUTH-013',
    family: 'csrf-session',
    title: 'State-Changing HTTP GET Route Handler',
    defaultSeverity: 'warning',
    standard: 'CWE-352 / RFC 9110',
    description:
      'Detects HTTP GET route handlers performing state mutations (delete, update, create, transfer, approve) vulnerable to CSRF and prefetch side-effects.',
    recommendation:
      'Move state-changing operations to POST, PUT, PATCH, or DELETE endpoints protected by authentication and CSRF controls.',
  }),
  Object.freeze({
    id: 'AUTH-014',
    family: 'csrf-session',
    title: 'Disabled CSRF Protection or Insecure Auth Cookie Attributes',
    defaultSeverity: 'error',
    standard: 'CWE-352 / CWE-614',
    description:
      'Detects explicit CSRF disablement (csrf().disable(), @csrf_exempt, WTF_CSRF_ENABLED=False, IgnoreAntiforgeryToken) or auth/session cookies missing HttpOnly/Secure flags.',
    recommendation:
      'Keep CSRF protection enabled on cookie-authenticated endpoints and set HttpOnly: true, Secure: true, and SameSite: Lax/Strict on session cookies.',
  }),
]);

export const RULE_MAP = Object.freeze(
  Object.fromEntries(RULES.map((rule) => [rule.id, rule])),
);
