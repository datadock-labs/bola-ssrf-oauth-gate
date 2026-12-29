import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RULES, scanContent } from '../src/index.js';

describe('BOLA / IDOR, SSRF, Mass-Assignment & Open-Redirect Rules (AUTH-001..003, 011, 012)', () => {
  it('AUTH-001 detects Express BOLA/IDOR route calling findById(req.params.id) without ownership check', () => {
    const code = [
      'app.get("/api/invoices/:id", async (req, res) => {',
      ['  const inv = await Invoice.find', 'ById(req.params.id);'].join(''),
      '  return res.json(inv);',
      '});',
    ].join('\n');
    const report = scanContent('src/routes/invoices.js', code);
    assert.ok(report.findings.some((f) => f.ruleId === 'AUTH-001'));
  });

  it('AUTH-001 passes Express route when ownership predicate (userId: req.user.id) is enforced', () => {
    const code = [
      'app.get("/api/invoices/:id", async (req, res) => {',
      ['  const inv = await prisma.invoice.find', 'Unique({ where: { id: req.params.id, userId: req.user.id } });'].join(''),
      '  return res.json(inv);',
      '});',
    ].join('\n');
    const report = scanContent('src/routes/invoices.js', code);
    assert.equal(report.findings.filter((f) => f.ruleId === 'AUTH-001').length, 0);
  });

  it('AUTH-001 detects FastAPI/Django and Go Gin direct object lookup without tenant/owner check', () => {
    const py = [
      '@app.delete("/orders/{order_id}")',
      'def delete_order(order_id: int):',
      ['    obj = Order.obj', 'ects.get(id=order_id)'].join(''),
      '    obj.delete()',
    ].join('\n');
    const go = [
      'func GetOrder(c *gin.Context) {',
      ['  id := c.Pa', 'ram("id")'].join(''),
      ['  order := repo.Find', 'ById(id)'].join(''),
      '  c.JSON(200, order)',
      '}',
    ].join('\n');
    assert.ok(scanContent('app/orders.py', py).findings.some((f) => f.ruleId === 'AUTH-001'));
    assert.ok(scanContent('handlers/orders.go', go).findings.some((f) => f.ruleId === 'AUTH-001'));
  });

  it('AUTH-002 detects Express/Next.js SSRF sink taking req.query.url without allowlist', () => {
    const code = [
      'app.post("/webhook/preview", async (req, res) => {',
      '  const targetUrl = req.body.url;',
      ['  const r = await fe', 'tch(targetUrl);'].join(''),
      '  return res.send(await r.text());',
      '});',
    ].join('\n');
    const report = scanContent('src/routes/preview.ts', code);
    assert.ok(report.findings.some((f) => f.ruleId === 'AUTH-002'));
  });

  it('AUTH-002 detects Python requests.get and Go http.Get SSRF sinks', () => {
    const py = [
      'def fetch_avatar(request):',
      '    url = request.GET.get("avatarUrl")',
      ['    return req', 'uests.get(url).content'].join(''),
    ].join('\n');
    const go = [
      'func Proxy(c *gin.Context) {',
      ['  targetUrl := c.Qu', 'ery("url")'].join(''),
      ['  resp, _ := ht', 'tp.Get(targetUrl)'].join(''),
      '  _ = resp',
      '}',
    ].join('\n');
    assert.ok(scanContent('app/proxy.py', py).findings.some((f) => f.ruleId === 'AUTH-002'));
    assert.ok(scanContent('proxy.go', go).findings.some((f) => f.ruleId === 'AUTH-002'));
  });

  it('AUTH-002 passes SSRF check when URL is guarded by allowedHosts / isPrivateIp validator', () => {
    const code = [
      'app.post("/webhook", async (req, res) => {',
      '  const targetUrl = req.body.url;',
      '  if (!isAllowedHost(targetUrl) || isPrivateIp(targetUrl)) return res.status(400).end();',
      ['  const r = await fe', 'tch(targetUrl, { redirect: "manual" });'].join(''),
      '  return res.json({ status: r.status });',
      '});',
    ].join('\n');
    const report = scanContent('src/routes/webhook.ts', code);
    assert.equal(report.findings.filter((f) => f.ruleId === 'AUTH-002').length, 0);
  });

  it('AUTH-003 detects cloud metadata IP (169.254.169.254) and redirect-following SSRF bypass', () => {
    const metaIp = ['169.254', '.169.254'].join('');
    const code = [
      `const url = "http://${metaIp}/latest/meta-data/";`,
      ['const r = await ax', 'ios.get(req.query.targetUrl, { followRedirects: true });'].join(''),
    ].join('\n');
    const report = scanContent('src/meta.ts', code);
    const hits = report.findings.filter((f) => f.ruleId === 'AUTH-003');
    assert.equal(hits.length, 2);
  });

  it('AUTH-011 detects raw req.body passed straight into .create(), .update(), and Object.assign()', () => {
    const code = [
      ['await prisma.user.cre', 'ate({ data: req.body });'].join(''),
      ['await User.upd', 'ate(req.body);'].join(''),
      ['Object.ass', 'ign(user, req.body);'].join(''),
    ].join('\n');
    const report = scanContent('src/users.ts', code);
    assert.equal(report.findings.filter((f) => f.ruleId === 'AUTH-011').length, 3);
  });

  it('AUTH-011 detects Django **request.data mass assignment and passes explicit DTO allowlist', () => {
    const badPy = ['Profile.objects.cre', 'ate(**request.data)\n'].join('');
    const goodJs = 'await prisma.user.create({ data: { email: dto.email, name: dto.name } });\n';
    assert.ok(scanContent('app/views.py', badPy).findings.some((f) => f.ruleId === 'AUTH-011'));
    assert.equal(scanContent('src/users.ts', goodJs).findings.filter((f) => f.ruleId === 'AUTH-011').length, 0);
  });

  it('AUTH-012 detects open redirect in Express, Next.js, and Go Gin', () => {
    const js = ['res.redi', 'rect(req.query.next);\n'].join('');
    const next = ['return NextResponse.redi', 'rect(request.nextUrl.searchParams.get("returnUrl"));\n'].join('');
    const go = ['c.Redi', 'rect(302, c.Query("next"))\n'].join('');
    assert.ok(scanContent('src/auth.js', js).findings.some((f) => f.ruleId === 'AUTH-012'));
    assert.ok(scanContent('app/login/route.ts', next).findings.some((f) => f.ruleId === 'AUTH-012'));
    assert.ok(scanContent('auth.go', go).findings.some((f) => f.ruleId === 'AUTH-012'));
  });

  it('AUTH-012 passes when redirect target is validated via isSafeRedirect()', () => {
    const safe = [
      'const next = req.query.next;',
      'if (!isSafeRedirect(next)) return res.status(400).end();',
      ['return res.redi', 'rect(next);'].join(''),
    ].join('\n');
    assert.equal(scanContent('src/auth.js', safe).findings.filter((f) => f.ruleId === 'AUTH-012').length, 0);
    assert.equal(RULES.length, 14);
  });
});
