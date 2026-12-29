import { RULE_MAP } from '../rules.js';
import { createFinding, isCommentLine, isDocOrRegexLine, stripQuotedStrings, truncate } from '../utils.js';

const JWT_DECODE_UNVERIFIED_RE = /\b(?:jwt\.decode|jose\.decodeJwt|jwtDecode|parseClaimsJwt)\s*\(/;
const PY_JWT_UNVERIFIED_OPT_RE = /verify_signature["']?\s*:\s*False|\bverify\s*=\s*False\b/;

const JWT_ALG_NONE_RE = /algorithms\s*[:=]\s*\[[^\]]*["']none["']|["']alg["']\s*:\s*["']none["']|SignatureAlgorithm\.NONE/i;
const JWT_MIXED_ALG_RE = /algorithms\s*[:=]\s*\[[^\]]*["']HS(?:256|384|512)["'][^\]]*["'](?:RS|ES|PS)(?:256|384|512)["']|algorithms\s*[:=]\s*\[[^\]]*["'](?:RS|ES|PS)(?:256|384|512)["'][^\]]*["']HS(?:256|384|512)["']/i;

const JWT_VERIFY_CALL_RE = /\bjwt\.verify\s*\(/;
const JWT_DISABLE_CLAIMS_RE = /\b(?:ignoreExpiration\s*:\s*true|verify_exp["']?\s*:\s*False|ValidateLifetime\s*=\s*false|ValidateIssuer\s*=\s*false|ValidateAudience\s*=\s*false)/;

const HARDCODED_JWT_SECRET_RES = [
  {
    label: 'hardcoded literal secret in jwt.sign/verify/encode',
    re: /\bjwt\.(?:sign|verify|encode)\s*\([^,\n]+,\s*(['"])([^'"\n]{3,80})\1/,
  },
  {
    label: 'hardcoded JWT_SECRET assignment',
    re: /\b(?:JWT_SECRET|JWT_SIGNING_KEY|TOKEN_SECRET)\s*[:=]\s*(['"])([^'"\n]{3,80})\1/,
  },
  {
    label: 'hardcoded SymmetricSecurityKey / Keys.hmacShaKeyFor',
    re: /\b(?:SymmetricSecurityKey\s*\(\s*Encoding\.UTF8\.GetBytes|Keys\.hmacShaKeyFor)\s*\(\s*(['"])([^'"\n]{3,80})\1/,
  },
];

const PLACEHOLDER_SECRET_RE = /^(?:\$\{[^}]+\}|<[^>]+>|process\.env\.|os\.environ|ENV\[)/i;

const OAUTH_DEPRECATED_RES = [
  {
    label: 'OAuth 2.0 Implicit Grant (response_type=token)',
    re: /(?:response_type\s*=\s*token\b|["']?response_?type["']?\s*[:=]\s*["']token(?:\s+id_token)?["'])/i,
  },
  {
    label: 'OAuth 2.0 ROPC Grant (grant_type=password)',
    re: /(?:grant_type\s*=\s*password\b|["']?grant_?type["']?\s*[:=]\s*["']password["'])/i,
  },
];

const PKCE_INSECURE_RES = [
  {
    label: 'PKCE code_challenge_method=plain',
    re: /(?:code_challenge_method\s*=\s*plain\b|["']?code_?[Cc]hallenge_?[Mm]ethod["']?\s*[:=]\s*["']plain["'])/i,
  },
  {
    label: 'PKCE explicitly disabled (pkce: false)',
    re: /\b(?:pkce|usePkce|requirePkce)\s*[:=]\s*(?:false|False)\b/,
  },
];

const OAUTH_CODE_FLOW_RE = /(?:response_type\s*=\s*code\b|["']?response_?type["']?\s*[:=]\s*["']code["'])/i;

export function analyzeJwtAndOAuth(file, config = {}) {
  const findings = [];
  if (!file.isCodeFile && !file.isConfigFile) return findings;

  const lines = file.content.split('\n');
  const ext = file.ext || '';

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line) || isDocOrRegexLine(line)) continue;
    const codeOnly = stripQuotedStrings(line);
    const windowText = lines.slice(i, Math.min(lines.length, i + 6)).join(' ');

    // AUTH-004: jwt.decode() without verification
    if (JWT_DECODE_UNVERIFIED_RE.test(codeOnly)) {
      const isPyVerifiedDecode =
        ext === '.py' &&
        /\bjwt\.decode\s*\(/.test(codeOnly) &&
        !PY_JWT_UNVERIFIED_OPT_RE.test(windowText) &&
        /\balgorithms\s*=/.test(windowText);
      const hasVerifyNearby = /\b(?:jwt\.verify|jwtVerify|parseSignedClaims)\s*\(/.test(file.content);

      if (ext === '.py' && PY_JWT_UNVERIFIED_OPT_RE.test(windowText)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-004'], {
            file: file.path,
            line: i + 1,
            message: 'PyJWT jwt.decode() disables signature verification (verify_signature=False).',
            evidence: truncate(line.trim(), 140),
          }),
        );
      } else if (!isPyVerifiedDecode && (ext !== '.py' && !hasVerifyNearby)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-004'], {
            file: file.path,
            line: i + 1,
            message: 'Unverified JWT decode() used without cryptographic jwt.verify() signature check.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }

    // AUTH-005: JWT algorithm none, missing allowlist, or mixed HS+RS
    if (JWT_ALG_NONE_RE.test(line)) {
      findings.push(
        createFinding(RULE_MAP['AUTH-005'], {
          file: file.path,
          line: i + 1,
          message: 'JWT verification permits insecure "none" algorithm.',
          evidence: truncate(line.trim(), 140),
        }),
      );
    } else if (JWT_MIXED_ALG_RE.test(windowText) && /algorithms\s*[:=]/.test(codeOnly)) {
      findings.push(
        createFinding(RULE_MAP['AUTH-005'], {
          file: file.path,
          line: i + 1,
          message: 'JWT algorithms allowlist mixes symmetric (HS*) and asymmetric (RS*/ES*) algorithms (key-confusion risk).',
          evidence: truncate(line.trim(), 140),
        }),
      );
    } else if (JWT_VERIFY_CALL_RE.test(codeOnly) && !/\balgorithms\s*:/.test(windowText)) {
      findings.push(
        createFinding(RULE_MAP['AUTH-005'], {
          file: file.path,
          line: i + 1,
          message: 'jwt.verify() call is missing an explicit algorithms allowlist (e.g. algorithms: ["RS256"]).',
          evidence: truncate(line.trim(), 140),
        }),
      );
    } else if (ext === '.py' && /\bjwt\.decode\s*\(/.test(codeOnly) && !/\balgorithms\s*=/.test(windowText) && !PY_JWT_UNVERIFIED_OPT_RE.test(windowText)) {
      findings.push(
        createFinding(RULE_MAP['AUTH-005'], {
          file: file.path,
          line: i + 1,
          message: 'PyJWT jwt.decode() is missing an explicit algorithms=[...] allowlist.',
          evidence: truncate(line.trim(), 140),
        }),
      );
    }

    // AUTH-006: JWT missing exp/issuer/audience checks
    if (JWT_DISABLE_CLAIMS_RE.test(codeOnly) || (ext === '.py' && /verify_exp["']?\s*:\s*False/.test(line))) {
      findings.push(
        createFinding(RULE_MAP['AUTH-006'], {
          file: file.path,
          line: i + 1,
          message: 'JWT validation disables critical claim verification (expiration, issuer, or audience).',
          evidence: truncate(line.trim(), 140),
        }),
      );
    } else if (
      config.requireJwtIssAud !== false &&
      JWT_VERIFY_CALL_RE.test(codeOnly) &&
      /\balgorithms\s*:/.test(windowText) &&
      (!/\bissuer\s*:/.test(windowText) || !/\baudience\s*:/.test(windowText))
    ) {
      findings.push(
        createFinding(RULE_MAP['AUTH-006'], {
          file: file.path,
          line: i + 1,
          message: 'jwt.verify() is missing explicit issuer and/or audience validation.',
          evidence: truncate(line.trim(), 140),
        }),
      );
    }

    // AUTH-007: Hardcoded / weak JWT signing secret
    for (const pat of HARDCODED_JWT_SECRET_RES) {
      const m = line.match(pat.re);
      if (m && m[2] && !PLACEHOLDER_SECRET_RE.test(m[2])) {
        findings.push(
          createFinding(RULE_MAP['AUTH-007'], {
            file: file.path,
            line: i + 1,
            message: `Weak or hardcoded JWT signing secret detected (${pat.label}).`,
            evidence: `${pat.label} ([REDACTED])`,
          }),
        );
        break;
      }
    }

    // AUTH-008: Deprecated OAuth 2.0 Implicit or ROPC flow
    for (const pat of OAUTH_DEPRECATED_RES) {
      if (pat.re.test(line)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-008'], {
            file: file.path,
            line: i + 1,
            message: `Deprecated OAuth 2.0 grant prohibited by OAuth 2.1: ${pat.label}.`,
            evidence: truncate(line.trim(), 140),
          }),
        );
        break;
      }
    }

    // AUTH-009: OAuth 2.1 PKCE plain / disabled / missing S256
    let reportedPkce = false;
    for (const pat of PKCE_INSECURE_RES) {
      if (pat.re.test(line)) {
        reportedPkce = true;
        findings.push(
          createFinding(RULE_MAP['AUTH-009'], {
            file: file.path,
            line: i + 1,
            message: `Insecure OAuth 2.1 PKCE configuration: ${pat.label}.`,
            evidence: truncate(line.trim(), 140),
          }),
        );
        break;
      }
    }
    if (!reportedPkce && OAUTH_CODE_FLOW_RE.test(line)) {
      const block = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 10)).join(' ');
      if (!/code_?challenge(?:_?method)?/i.test(block) && !/\bS256\b/.test(block)) {
        findings.push(
          createFinding(RULE_MAP['AUTH-009'], {
            file: file.path,
            line: i + 1,
            message: 'OAuth authorization code request (response_type=code) is missing PKCE code_challenge_method=S256.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  return findings;
}
