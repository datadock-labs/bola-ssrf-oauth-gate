import { RULE_MAP } from '../rules.js';
import { createFinding, isCommentLine, isDocOrRegexLine, stripQuotedStrings, truncate } from '../utils.js';

const WILDCARD_CORS_RE = /(?:Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|\borigin\s*:\s*(?:["']\*["']|true\b)|\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]|\ballowedOrigins\s*\(\s*["']\*["']\s*\)|\bAllowAnyOrigin\s*\(\s*\))/i;

const CORS_CREDENTIALS_RE = /(?:Access-Control-Allow-Credentials["']?\s*[:,]\s*["']?true["']?|\bcredentials\s*:\s*true\b|\ballow_credentials\s*=\s*True\b|\ballowCredentials\s*\(\s*true\s*\)|\bAllowCredentials\s*\(\s*\))/i;

const GET_ROUTE_DECL_RE = /\b(?:app|router|fastify|r)\.get\s*\(|@GetMapping\b|@(?:app|router)\.get\s*\(|\[HttpGet\b|\bexport\s+(?:async\s+)?function\s+GET\s*\(/;
const MUTATION_PATH_RE = /["'`][^"'`]*\/(?:delete|remove|destroy|transfer|approve|revoke|reset|disable|cancel|logout|promote)(?:\/|\b)/i;
const MUTATION_BODY_RE = /\.(?:delete|deleteMany|destroy|remove|update|updateMany|create|insert|save|findByIdAndDelete)\s*\(|\b(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET|INSERT\s+INTO)\b/i;

const AUTH_COOKIE_NAME_RE = /(?:session|sid|token|auth|jwt|refresh|access_token)/i;
const CSRF_DISABLE_RE = /\bcsrf\s*\(\s*\)\s*\.disable\s*\(\s*\)|\bcsrf\s*\([^)]*disable\s*\(\s*\)|@csrf_exempt\b|\bWTF_CSRF_ENABLED\s*=\s*False\b|\[IgnoreAntiforgeryToken\b|\bcsrf\s*:\s*false\b/i;

export function analyzeCorsAndCsrf(file) {
  const findings = [];
  if (!file.isCodeFile && !file.isConfigFile) return findings;

  const lines = file.content.split('\n');

  // AUTH-010: Wildcard CORS combined with credentials: true
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line) || isDocOrRegexLine(line)) continue;
    if (WILDCARD_CORS_RE.test(line)) {
      const ctx = lines.slice(Math.max(0, i - 6), Math.min(lines.length, i + 8)).join('\n');
      if (CORS_CREDENTIALS_RE.test(ctx)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-010'], {
            file: file.path,
            line: i + 1,
            message: 'Wildcard CORS origin (*) combined with credentials enabled exposes authenticated responses cross-origin.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  // AUTH-013: State-changing GET route
  if (file.isCodeFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (isCommentLine(line) || isDocOrRegexLine(line)) continue;
      const codeOnly = stripQuotedStrings(line);
      if (!GET_ROUTE_DECL_RE.test(codeOnly)) continue;

      const bodyWindow = lines.slice(i, Math.min(lines.length, i + 10)).join('\n');
      if (MUTATION_PATH_RE.test(line) || MUTATION_BODY_RE.test(bodyWindow)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-013'], {
            file: file.path,
            line: i + 1,
            message: 'HTTP GET route performs state-changing mutation; use POST/PUT/PATCH/DELETE with CSRF protection.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  // AUTH-014: Disabled CSRF protection or insecure auth/session cookie flags
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line) || isDocOrRegexLine(line)) continue;
    const codeOnly = stripQuotedStrings(line);

    if (/csrf/i.test(codeOnly) || /IgnoreAntiforgeryToken/.test(codeOnly)) {
      if (CSRF_DISABLE_RE.test(codeOnly)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-014'], {
            file: file.path,
            line: i + 1,
            message: 'CSRF protection explicitly disabled on web/API endpoint.',
            evidence: truncate(line.trim(), 140),
          }),
        );
        continue;
      }
    }

    if (/\b(?:res\.cookie|set_cookie|cookies\.set|SetCookie|HttpCookie|session\s*\(\s*\{)/i.test(codeOnly)) {
      const cookieCtx = lines.slice(i, Math.min(lines.length, i + 8)).join(' ');
      if (AUTH_COOKIE_NAME_RE.test(cookieCtx)) {
        const insecureHttpOnly = /\b(?:httpOnly|httponly|HttpOnly)\s*[:=]\s*(?:false|False)\b/.test(cookieCtx);
        const insecureSecure = /\b(?:secure|Secure)\s*[:=]\s*(?:false|False)\b/.test(cookieCtx);
        const sameSiteNoneNoSecure =
          /\bsameSite\s*[:=]\s*["']none["']/i.test(cookieCtx) &&
          !/\b(?:secure|Secure)\s*[:=]\s*(?:true|True)\b/.test(cookieCtx);
        if (insecureHttpOnly || insecureSecure || sameSiteNoneNoSecure) {
          findings.push(
            createFinding(RULE_MAP['AUTH-014'], {
              file: file.path,
              line: i + 1,
              message: 'Auth/session cookie configured with insecure flags (httpOnly: false, secure: false, or SameSite=None without Secure).',
              evidence: truncate(line.trim(), 140),
            }),
          );
        }
      }
    }
  }

  return findings;
}
