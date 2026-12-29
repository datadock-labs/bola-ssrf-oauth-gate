import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('JWT, OAuth 2.1, CORS & CSRF Rules (AUTH-004..010, 013, 014)', () => {
  it('AUTH-004 detects jwt.decode() without verify() in JS and verify_signature=False in Python', () => {
    const js = ['const claims = jw', 't.decode(req.headers.authorization);\n'].join('');
    const py = ['payload = jw', 't.decode(token, options={"verify_signature": False})\n'].join('');
    assert.ok(scanContent('src/middleware.js', js).findings.some((f) => f.ruleId === 'AUTH-004'));
    assert.ok(scanContent('app/auth.py', py).findings.some((f) => f.ruleId === 'AUTH-004'));
  });

  it('AUTH-005 detects algorithms: ["none"], missing algorithms allowlist, and HS256+RS256 key confusion', () => {
    const algNone = ['jw', 't.verify(token, key, { alg', 'orithms: ["no', 'ne"] });\n'].join('');
    const missingAlg = ['jw', 't.verify(token, pubKey);\n'].join('');
    const mixedAlg = ['jw', 't.verify(token, pubKey, { algorithms: ["HS256", "RS256"], issuer: "a", audience: "b" });\n'].join('');

    assert.ok(scanContent('src/a.js', algNone).findings.some((f) => f.ruleId === 'AUTH-005'));
    assert.ok(scanContent('src/b.js', missingAlg).findings.some((f) => f.ruleId === 'AUTH-005'));
    assert.ok(scanContent('src/c.js', mixedAlg).findings.some((f) => f.ruleId === 'AUTH-005'));
  });

  it('AUTH-005 and AUTH-006 pass properly hardened jwt.verify() with explicit algorithm, issuer, and audience', () => {
    const good = [
      ['const claims = jw', 't.verify(token, publicKey, {'].join(''),
      '  algorithms: ["RS256"],',
      '  issuer: "https://auth.example.com",',
      '  audience: "api-prod",',
      '});',
    ].join('\n');
    const report = scanContent('src/jwt.ts', good);
    assert.equal(report.counts.total, 0);
  });

  it('AUTH-006 detects ignoreExpiration: true, ValidateLifetime = false, and missing issuer/audience', () => {
    const js1 = ['jw', 't.verify(token, pub, { algorithms: ["RS256"], ignoreExpiration: true, issuer: "x", audience: "y" });\n'].join('');
    const js2 = ['jw', 't.verify(token, pub, { algorithms: ["RS256"] });\n'].join('');
    const cs = ['opts.TokenValidationParameters.Validate', 'Lifetime = false;\n'].join('');

    assert.ok(scanContent('src/j1.ts', js1).findings.some((f) => f.ruleId === 'AUTH-006'));
    assert.ok(scanContent('src/j2.ts', js2).findings.some((f) => f.ruleId === 'AUTH-006'));
    assert.ok(scanContent('Startup.cs', cs).findings.some((f) => f.ruleId === 'AUTH-006'));
  });

  it('AUTH-007 detects weak/hardcoded JWT signing secrets across JS, Java, and C#', () => {
    const js = ['jw', 't.sign({ sub: 1 }, "super-secret-dev-key");\n'].join('');
    const envAssign = ['const JWT_', 'SECRET = "changeme123";\n'].join('');
    const cs = ['new Symmetric', 'SecurityKey(Encoding.UTF8.GetBytes("hardcoded-key-123"));\n'].join('');

    assert.ok(scanContent('src/sign.js', js).findings.some((f) => f.ruleId === 'AUTH-007'));
    assert.ok(scanContent('src/cfg.js', envAssign).findings.some((f) => f.ruleId === 'AUTH-007'));
    assert.ok(scanContent('Auth.cs', cs).findings.some((f) => f.ruleId === 'AUTH-007'));
  });

  it('AUTH-008 detects deprecated OAuth 2.0 response_type=token (implicit) and grant_type=password (ROPC)', () => {
    const implicit = ['const url = "https://idp.example/auth?client_id=1&response_', 'type=token";\n'].join('');
    const ropc = ['const body = { grant_', 'type: "password", username, password };\n'].join('');

    assert.ok(scanContent('src/oauth.ts', implicit).findings.some((f) => f.ruleId === 'AUTH-008'));
    assert.ok(scanContent('src/oauth.ts', ropc).findings.some((f) => f.ruleId === 'AUTH-008'));
  });

  it('AUTH-009 detects PKCE plain method, disabled pkce, and response_type=code omitting S256', () => {
    const plain = ['const q = "response_', 'type=code&code_challenge_', 'method=plain";\n'].join('');
    const disabled = ['const oauth = { pk', 'ce: false };\n'].join('');
    const missing = ['const q = "https://idp.example/authorize?response_', 'type=code&client_id=abc";\n'].join('');
    const good = ['const q = "https://idp.example/authorize?response_', 'type=code&code_challenge=xyz&code_challenge_method=S256";\n'].join('');

    assert.ok(scanContent('src/pkce1.ts', plain).findings.some((f) => f.ruleId === 'AUTH-009'));
    assert.ok(scanContent('src/pkce2.ts', disabled).findings.some((f) => f.ruleId === 'AUTH-009'));
    assert.ok(scanContent('src/pkce3.ts', missing).findings.some((f) => f.ruleId === 'AUTH-009'));
    assert.equal(scanContent('src/pkce4.ts', good).findings.filter((f) => f.ruleId === 'AUTH-009').length, 0);
  });

  it('AUTH-010 detects wildcard CORS combined with credentials: true across Express, FastAPI, and ASP.NET', () => {
    const express = ['app.use(cors({ orig', 'in: "*", creden', 'tials: true }));\n'].join('');
    const fastapi = ['app.add_middleware(CORSMiddleware, allow_orig', 'ins=["*"], allow_creden', 'tials=True)\n'].join('');
    const safe = 'app.use(cors({ origin: ["https://app.example.com"], credentials: true }));\n';

    assert.ok(scanContent('src/server.js', express).findings.some((f) => f.ruleId === 'AUTH-010'));
    assert.ok(scanContent('app/main.py', fastapi).findings.some((f) => f.ruleId === 'AUTH-010'));
    assert.equal(scanContent('src/safe.js', safe).findings.filter((f) => f.ruleId === 'AUTH-010').length, 0);
  });

  it('AUTH-013 detects state-changing GET routes and passes read-only GET routes', () => {
    const badPath = ['app.g', 'et("/account/delete", handler);\n'].join('');
    const badBody = [
      ['app.g', 'et("/api/items/:id", async (req, res) => {'].join(''),
      '  await prisma.item.delete({ where: { id: req.params.id, userId: req.user.id } });',
      '  res.end();',
      '});',
    ].join('\n');
    const goodGet = 'app.get("/api/health", (req, res) => res.json({ ok: true }));\n';

    assert.ok(scanContent('src/r1.js', badPath).findings.some((f) => f.ruleId === 'AUTH-013'));
    assert.ok(scanContent('src/r2.js', badBody).findings.some((f) => f.ruleId === 'AUTH-013'));
    assert.equal(scanContent('src/r3.js', goodGet).findings.filter((f) => f.ruleId === 'AUTH-013').length, 0);
  });

  it('AUTH-014 detects Spring csrf().disable(), Django @csrf_exempt, and insecure auth cookie flags', () => {
    const spring = ['http.cs', 'rf().disable();\n'].join('');
    const django = ['@cs', 'rf_exempt\ndef transfer(request): pass\n'].join('');
    const cookie = ['res.coo', 'kie("session_id", sid, { httpOnly: false, secure: false });\n'].join('');
    const safeCookie = ['res.coo', 'kie("session_id", sid, { httpOnly: true, secure: true, sameSite: "lax" });\n'].join('');

    assert.ok(scanContent('SecurityConfig.java', spring).findings.some((f) => f.ruleId === 'AUTH-014'));
    assert.ok(scanContent('views.py', django).findings.some((f) => f.ruleId === 'AUTH-014'));
    assert.ok(scanContent('src/login.js', cookie).findings.some((f) => f.ruleId === 'AUTH-014'));
    assert.equal(scanContent('src/login.js', safeCookie).findings.filter((f) => f.ruleId === 'AUTH-014').length, 0);
  });

  it('AUTH-004 detects Spring JJWT parseClaimsJwt() without signature verification', () => {
    const java = ['Jwts.parser().parse', 'ClaimsJwt(token).getBody();\n'].join('');
    assert.ok(scanContent('JwtFilter.java', java).findings.some((f) => f.ruleId === 'AUTH-004'));
  });

  it('AUTH-005 detects Python PyJWT jwt.decode missing algorithms allowlist', () => {
    const py = ['payload = jw', 't.decode(token, public_key)\n'].join('');
    assert.ok(scanContent('app/jwt_util.py', py).findings.some((f) => f.ruleId === 'AUTH-005'));
  });

  it('AUTH-010 detects raw Access-Control-Allow-Origin: * header paired with credentials header', () => {
    const hdr = [
      ['res.setHeader("Access-Control-Allow-Ori', 'gin", "*");'].join(''),
      ['res.setHeader("Access-Control-Allow-Creden', 'tials", "true");'].join(''),
    ].join('\n');
    assert.ok(scanContent('src/cors.js', hdr).findings.some((f) => f.ruleId === 'AUTH-010'));
  });

  it('AUTH-014 detects SameSite=None cookie missing secure: true', () => {
    const bad = ['res.coo', 'kie("auth_token", tok, { httpOnly: true, sameSite: "none" });\n'].join('');
    assert.ok(scanContent('src/cookie.js', bad).findings.some((f) => f.ruleId === 'AUTH-014'));
  });
});
