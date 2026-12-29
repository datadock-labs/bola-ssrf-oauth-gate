import { RULE_MAP } from '../rules.js';
import { createFinding, isCommentLine, isDocOrRegexLine, stripQuotedStrings, truncate } from '../utils.js';

const ROUTE_ID_RE = /(?::id\b|:[a-zA-Z]+Id\b|req\.params\.(?:id|[a-zA-Z]+Id)\b|\bparams\.(?:id|[a-zA-Z]+Id)\b|@PathVariable\b|c\.Param\s*\(\s*["'][^"']*id["']\s*\)|\/\{[^}]*id[^}]*\})/i;

const DIRECT_DB_ID_LOOKUP_RE = /\b(?:findById|findByIdAndDelete|findByIdAndUpdate|findByPk|findUnique|findUniqueOrThrow|findFirst|FindAsync|FindById|deleteById|removeById)\s*\(|\bobjects\.(?:get|filter)\s*\(\s*(?:id|pk)\s*=|\bDELETE\s+FROM\s+\w+\s+WHERE\s+id\s*=/i;

const OWNERSHIP_GUARD_RE = /\b(?:userId|user_id|ownerId|owner_id|tenantId|tenant_id|orgId|org_id|accountId|account_id|createdBy|created_by|req\.user|request\.user|current_user|getCurrentUser|principal|User\.Identity|authorize|checkOwnership|canAccess|assertOwner|hasPermission|@PreAuthorize|IsOwner)\b/i;

// Outbound HTTP client sinks grouped to avoid literal call syntax in source
const SSRF_SINK_RE = /(?:^|[^\w$.])(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|got(?:\.(?:get|post))?|undici\.request|requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|request)|urllib\.request\.urlopen|http\.Get|http\.NewRequest|WebClient\.(?:create|builder)|restTemplate\.(?:getForObject|exchange)|httpClient\.(?:GetAsync|SendAsync|GetStringAsync))\s*\(/;

const USER_URL_SOURCE_RE = /\b(?:req\.(?:query|body|params)|request\.(?:args|GET|POST|json|data|form|query_params)|searchParams\.get|c\.Query|c\.Param|@RequestParam|targetUrl|webhookUrl|callbackUrl|avatarUrl|imageUrl|fetchUrl|remoteUrl|userUrl|urlParam)\b/i;

const SSRF_GUARD_RE = /\b(?:allowlist|allowedHosts|allowedDomains|isAllowedHost|isPrivateIp|isPrivateIP|validateUrl|validateOutboundUrl|ssrfGuard|assertSafeUrl|BLOCKED_CIDRS|net\.isIP|hostname\s*===|startsWith\s*\(\s*["']https:\/\/(?:api|hooks)\.)/i;

const METADATA_IP_RE = /(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254)/i;

const MASS_ASSIGNMENT_PATTERNS = [
  { label: 'ORM create/update with raw req.body', re: /\.(?:create|update|upsert|insert|createMany|updateMany|findByIdAndUpdate|findOneAndUpdate)\s*\(\s*(?:req\.body\b|\{\s*(?:data|where[^}]+,\s*data)\s*:\s*req\.body\b)/ },
  { label: 'Object.assign with raw req.body', re: /\bObject\.assign\s*\([^,\n]+,\s*req\.body\b/ },
  { label: 'Django/DRF/SQLAlchemy **request.data / **request.json', re: /\b(?:objects\.create|[A-Z][A-Za-z0-9_]*)\s*\(\s*\*\*\s*request\.(?:data|json|POST)\b/ },
];

const OPEN_REDIRECT_RE = /\b(?:res\.redirect|NextResponse\.redirect|Response\.redirect|HttpResponseRedirect|c\.Redirect|Redirect)\s*\([^)\n]*(?:req\.query|req\.body|req\.params|searchParams\.get|request\.args|request\.GET|c\.Query|returnUrl|nextUrl|redirectTo|redirectUrl)/i;

const REDIRECT_GUARD_RE = /\b(?:isSafeRedirect|isLocalUrl|Url\.IsLocalUrl|allowedRedirects|allowedHosts|startsWith\s*\(\s*['"]\/['"]\s*\)\s*&&\s*!.*startsWith\s*\(\s*['"]\/\/['"]\)|safeRedirect)\b/i;

export function analyzeBolaAndSsrf(file) {
  const findings = [];
  if (!file.isCodeFile) return findings;

  const lines = file.content.split('\n');

  // AUTH-001: BOLA / IDOR direct DB lookup by request ID without ownership/tenant predicate
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line) || isDocOrRegexLine(line)) continue;
    const code = stripQuotedStrings(line);
    if (!DIRECT_DB_ID_LOOKUP_RE.test(code) && !/\bDELETE\s+FROM\s+\w+\s+WHERE\s+id\s*=/i.test(line)) continue;

    const windowStart = Math.max(0, i - 10);
    const windowEnd = Math.min(lines.length, i + 8);
    const context = lines.slice(windowStart, windowEnd).join('\n');

    if (ROUTE_ID_RE.test(context) && !OWNERSHIP_GUARD_RE.test(context)) {
      findings.push(
        createFinding(RULE_MAP['AUTH-001'], {
          file: file.path,
          line: i + 1,
          message: 'Direct object lookup/mutation using request ID without user/owner/tenant authorization predicate (BOLA/IDOR).',
          evidence: truncate(code.trim() || line.trim(), 140),
        }),
      );
    }
  }

  // AUTH-002 & AUTH-003: SSRF sinks & Cloud Metadata / Redirect Following
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line) || isDocOrRegexLine(line)) continue;

    if (METADATA_IP_RE.test(line) && !/block|deny|forbid|reject|disallow|ssrf/i.test(line)) {
      findings.push(
        createFinding(RULE_MAP['AUTH-003'], {
          file: file.path,
          line: i + 1,
          message: 'Cloud instance metadata endpoint referenced in application code (SSRF target).',
          evidence: truncate(line.trim(), 140),
        }),
      );
    }

    if (SSRF_SINK_RE.test(line)) {
      const windowStart = Math.max(0, i - 10);
      const windowEnd = Math.min(lines.length, i + 6);
      const ctx = lines.slice(windowStart, windowEnd).join('\n');
      const hasUserUrl = USER_URL_SOURCE_RE.test(ctx);
      const hasGuard = SSRF_GUARD_RE.test(ctx);

      if (hasUserUrl && !hasGuard) {
        findings.push(
          createFinding(RULE_MAP['AUTH-002'], {
            file: file.path,
            line: i + 1,
            message: 'User-controlled URL passed to outbound HTTP client without host allowlist or private-IP SSRF guard.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }

      if (
        hasUserUrl &&
        /\b(?:allow_redirects\s*=\s*True|followRedirects\s*:\s*true|redirect\s*:\s*['"]follow['"])/i.test(ctx)
      ) {
        findings.push(
          createFinding(RULE_MAP['AUTH-003'], {
            file: file.path,
            line: i + 1,
            message: 'Automatic HTTP redirect following enabled on user-controlled outbound request (SSRF redirect bypass).',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  // AUTH-011: Mass Assignment
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line)) continue;
    const code = stripQuotedStrings(line);
    for (const pat of MASS_ASSIGNMENT_PATTERNS) {
      if (pat.re.test(code)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-011'], {
            file: file.path,
            line: i + 1,
            message: `Mass assignment risk: ${pat.label}.`,
            evidence: truncate(line.trim(), 140),
          }),
        );
        break;
      }
    }
  }

  // AUTH-012: Open Redirect
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line)) continue;
    if (OPEN_REDIRECT_RE.test(line)) {
      const ctx = lines.slice(Math.max(0, i - 6), Math.min(lines.length, i + 2)).join('\n');
      if (!REDIRECT_GUARD_RE.test(ctx)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-012'], {
            file: file.path,
            line: i + 1,
            message: 'Open redirect: unvalidated user input passed directly to HTTP redirect response.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  return findings;
}
