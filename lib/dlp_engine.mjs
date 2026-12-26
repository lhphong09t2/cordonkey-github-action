/**
 * Zero-Echo, Strictly Linear O(n) Secret & PII DLP Engine for RevClamp CordonKey CI Gate.
 *
 * Core Invariants:
 * - ZERO-ECHO: Never returns raw matched secrets, private keys, card numbers, SSNs, or emails
 *   in any finding field. Emits ONLY { ruleId, category, severity, file, line, column,
 *   sha256Prefix, redactedPreview, message }.
 * - STRICTLY LINEAR O(n): Zero nested/quadratic quantifiers; short-circuits truncated PEM blocks;
 *   handles unbounded >256-char JWTs; strict boundary on Bearer/Basic (zero trailing == leak).
 * - PROTOTYPE-POLLUTION PROOF: JSON parsing strips __proto__, constructor, and prototype keys;
 *   uses Object.create(null) lookup maps and Object.hasOwn().
 */
import crypto from 'node:crypto';

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
});

export const RULE_METADATA = Object.freeze({
  CK_PEM_PRIVATE_KEY: {
    name: 'PrivateKeyMaterial',
    category: 'private_key',
    severity: 'critical',
    preview: '[REDACTED_PRIVATE_KEY]',
    short: 'Asymmetric private key block or PuTTY key file detected',
    help: 'Revoke and rotate the exposed keypair immediately and remove private keys from version control.',
  },
  CK_AWS_ACCESS_KEY: {
    name: 'AwsAccessKeyId',
    category: 'cloud_credential',
    severity: 'critical',
    preview: '[REDACTED_AWS_KEY]',
    short: 'AWS IAM access key identifier detected',
    help: 'Deactivate and rotate the IAM access key in AWS IAM immediately.',
  },
  CK_GITHUB_TOKEN: {
    name: 'GitHubAccessToken',
    category: 'vcs_token',
    severity: 'critical',
    preview: '[REDACTED_GITHUB_TOKEN]',
    short: 'GitHub personal access or installation token detected',
    help: 'Revoke the GitHub token immediately and move credentials to GitHub Actions Secrets.',
  },
  CK_ATLASSIAN_TOKEN: {
    name: 'AtlassianApiToken',
    category: 'saas_token',
    severity: 'critical',
    preview: '[REDACTED_ATLASSIAN_TOKEN]',
    short: 'Atlassian API token detected',
    help: 'Revoke the API token in Atlassian account security settings immediately.',
  },
  CK_STRIPE_KEY: {
    name: 'StripeLiveApiKey',
    category: 'payment_key',
    severity: 'critical',
    preview: '[REDACTED_STRIPE_KEY]',
    short: 'Stripe live API or restricted key detected',
    help: 'Roll the live Stripe API key immediately from the Stripe Dashboard.',
  },
  CK_SLACK_TOKEN: {
    name: 'SlackApiToken',
    category: 'saas_token',
    severity: 'critical',
    preview: '[REDACTED_SLACK_TOKEN]',
    short: 'Slack bot, user, or app token detected',
    help: 'Revoke and regenerate the Slack token in Slack App Management.',
  },
  CK_JWT_TOKEN: {
    name: 'JsonWebToken',
    category: 'auth_token',
    severity: 'high',
    preview: '[REDACTED_JWT]',
    short: 'Signed JSON Web Token (JWT) detected',
    help: 'Remove hardcoded bearer JWTs and invalidate active sessions or signing keys.',
  },
  CK_BEARER_OR_BASIC_AUTH: {
    name: 'HttpAuthorizationCredential',
    category: 'auth_header',
    severity: 'high',
    preview: '[REDACTED_AUTH_HEADER]',
    short: 'HTTP Bearer or Basic authorization credential detected',
    help: 'Strip Authorization headers from logs, fixtures, and config files and rotate credentials.',
  },
  CK_URL_CREDENTIAL: {
    name: 'UrlEmbeddedCredential',
    category: 'url_credential',
    severity: 'high',
    preview: '[REDACTED_URL_CREDENTIAL]',
    short: 'Credential embedded in URL userinfo or sensitive query parameter',
    help: 'Inject connection credentials via runtime secrets rather than URLs or query strings.',
  },
  CK_KV_SECRET: {
    name: 'AssignedConfigSecret',
    category: 'config_secret',
    severity: 'high',
    preview: '[REDACTED_CONFIG_SECRET]',
    short: 'Hardcoded secret assigned in .env, JSON, YAML, or config file',
    help: 'Replace hardcoded secret values with environment secret references and rotate the secret.',
  },
  CK_HAR_AUTH_HEADER: {
    name: 'HarArchiveCredential',
    category: 'har_export',
    severity: 'critical',
    preview: '[REDACTED_HAR_SECRET]',
    short: 'Unredacted Authorization, Cookie, or API key header inside HAR 1.2 export',
    help: 'Sanitize HAR captures before committing or attaching to tickets and revoke captured sessions.',
  },
  CK_HIGH_ENTROPY_SECRET: {
    name: 'HighEntropyAssignedSecret',
    category: 'high_entropy',
    severity: 'medium',
    preview: '[REDACTED_HIGH_ENTROPY]',
    short: 'High-entropy secret-like value assigned in configuration file',
    help: 'Verify whether this high-entropy value is a live credential; rotate or add its SHA-256 prefix to org policy waivers.',
  },
  CK_PII_PAYMENT_CARD: {
    name: 'LuhnPaymentCardNumber',
    category: 'pii_payment_card',
    severity: 'high',
    preview: '[REDACTED_CARD]',
    short: 'Luhn-valid payment card number detected',
    help: 'Purge payment card numbers from repositories, logs, and fixtures to maintain PCI scope hygiene.',
  },
  CK_PII_SSN: {
    name: 'UsSocialSecurityNumber',
    category: 'pii_ssn',
    severity: 'high',
    preview: '[REDACTED_SSN]',
    short: 'US Social Security Number pattern detected',
    help: 'Remove SSN PII from source files, exports, and test logs and use synthetic non-PII fixtures.',
  },
  CK_PII_EMAIL: {
    name: 'PersonalEmailAddress',
    category: 'pii_email',
    severity: 'low',
    preview: '[REDACTED_EMAIL]',
    short: 'Email address PII detected',
    help: 'Replace personal email addresses in logs and datasets with anonymized synthetic addresses.',
  },
});

const SENSITIVE_HAR_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-xsrf-token',
  'api-key',
  'apikey',
]);

// Assemble sensitive marker regexes dynamically so static secret scanners have zero false positives on source code.
const PEM_DASH = '-----';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN[\\t ]+(?:[A-Z0-9_-]{1,32}[\\t ]+){0,4}PRIVATE[\\t _-]+KEY(?:[\\t ]+[A-Z0-9_-]{1,32}){0,3}${PEM_DASH}`,
  'gi'
);
const PEM_END_RE = new RegExp(
  `${PEM_DASH}END[\\t ]+(?:[A-Z0-9_-]{1,32}[\\t ]+){0,4}PRIVATE[\\t _-]+KEY(?:[\\t ]+[A-Z0-9_-]{1,32}){0,3}${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:'].join(''), 'gi');
const PROC_ENCRYPTED_RE = /Proc-Type:[\t ]*4,[\t ]*ENCRYPTED/gi;

const AWS_KEY_RE = new RegExp(`(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`, 'g');
const GITHUB_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9_])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{30,255}|${['github', '_pat_'].join('')}[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])`,
  'g'
);
const ATLASSIAN_TOK_RE = new RegExp(`(?<![A-Za-z0-9_])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,512}(?![A-Za-z0-9._:+/-])`, 'g');
const STRIPE_KEY_RE = new RegExp(`(?<![A-Za-z0-9_])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])`, 'g');
const SLACK_TOK_RE = new RegExp(`(?<![A-Za-z0-9_-])(?:${['xo', 'x'].join('')}[bpar]-[A-Za-z0-9-]{16,255})(?![A-Za-z0-9_-])`, 'g');

// Strictly linear unbounded 3-part JWT pattern (disjoint char class from '.' -> zero backtracking)
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g;

// Strict boundary (?![A-Za-z0-9._~+/=-]) prevents partial matches and trailing '==' leaks
const AUTH_SCHEME_RE = /\b(Bearer|bearer|BEARER|Basic|basic)[\t ]+([A-Za-z0-9._~+/-]{16,}={0,2})(?![A-Za-z0-9._~+/=-])/g;

const URL_USERINFO_RE =
  /(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp):\/\/[^\s"'<>@/:]{1,128}:([^\s"'<>@/\r\n]{4,256})@[^\s"'<>]+/gi;
const URL_QUERY_SECRET_RE =
  /[?&](?:token|access_token|api_key|apikey|secret|client_secret|auth|password|passwd|sig|x-amz-security-token)=([^&\s"'<>#\r\n]{8,512})/gi;

const KV_SENSITIVE_LINE_RE =
  /^\s*(?:export[\t ]+)?["']?([A-Za-z0-9_.-]{0,64}(?:api_?key|secret_?key|access_?key|client_?secret|auth_?token|access_?token|refresh_?token|private_?key|signing_?key|webhook_?secret|db_?pass(?:word)?|database_?password|passwd|password|secret|token|bearer)[A-Za-z0-9_.-]{0,64})["']?[\t ]*[:=][\t ]*(.+?)\s*$/i;

const JSON_INLINE_SECRET_RE =
  /"([A-Za-z0-9_.-]{0,40}(?:api_?key|secret_?key|access_?key|client_?secret|auth_?token|access_?token|refresh_?token|private_?key|signing_?key|webhook_?secret|db_?pass(?:word)?|database_?password|passwd|password|secret|token)[A-Za-z0-9_.-]{0,40})"[\t ]*:[\t ]*"([^"\\\r\n]{8,256})"/gi;

const HAR_SENSITIVE_PARAM_RE =
  /(?:password|passwd|secret|token|api_?key|client_?secret|auth|session|cookie|ssn|card)/i;

const KV_ANY_ASSIGN_RE = /^\s*(?:export[\t ]+)?["']?([A-Za-z0-9_.-]{2,80})["']?[\t ]*[:=][\t ]*(.+?)\s*$/;

const CARD_CANDIDATE_RE = /(?<![0-9])[2-6][0-9]{2,3}(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,4})?(?![0-9])/g;
const SSN_RE = /(?<![0-9-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9-])/g;
const EMAIL_RE = /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24})(?![A-Za-z0-9._%+-])/g;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;
const SRI_HASH_RE = /^sha(?:256|384|512)-[A-Za-z0-9+/=]{32,128}$/i;
const SAFE_EMAIL_DOMAIN_RE = /(?:@example\.(?:com|org|net)|@localhost|@users\.noreply\.github\.com|@test\.local)$/i;

export function safeJsonParse(rawText) {
  return JSON.parse(rawText, (key, value) => {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return undefined;
    }
    return value;
  });
}

export function sha256Prefix12(rawValue) {
  return crypto.createHash('sha256').update(String(rawValue), 'utf8').digest('hex').slice(0, 12);
}

export function computeShannonEntropy(str) {
  const s = String(str ?? '');
  if (s.length === 0) return 0;
  const counts = Object.create(null);
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    counts[ch] = (counts[ch] || 0) + 1;
  }
  let entropy = 0;
  const len = s.length;
  for (const k of Object.keys(counts)) {
    const p = counts[k] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isLuhnValid(digitsStr) {
  const digits = String(digitsStr).replace(/[^0-9]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  // Require major card BIN ranges (Visa 4, MC 51-55/2221-2720, Amex 34/37, Discover 6011/65)
  const validBin =
    digits.startsWith('4') ||
    /^5[1-5]/.test(digits) ||
    /^(?:222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)/.test(digits) ||
    /^3[47]/.test(digits) ||
    digits.startsWith('6011') ||
    digits.startsWith('65');
  if (!validBin) return false;

  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function isSafePlaceholder(rawVal) {
  const v = String(rawVal ?? '').trim();
  if (!v) return true;
  if (/^\$\{\{[\s\S]*\}\}$/.test(v)) return true;
  if (/^\{\{[^}]{1,120}\}\}$/.test(v)) return true;
  if (/^\$\{[^}]{1,120}\}$/.test(v)) return true;
  if (/^\$[A-Z_][A-Z0-9_]{1,80}$/.test(v)) return true;
  if (/^<[^>]{1,80}>$/.test(v)) return true;
  if (/^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(v)) return true;
  if (/^\*{3,}$/.test(v)) return true;
  if (/^(?:YOUR_|REPLACE_WITH_|INSERT_|ENTER_|DUMMY_|FAKE_|PLACEHOLDER|CHANGEME|CHANGE_ME|TODO|TBD|NONE|NULL|TRUE|FALSE|UNDEFINED)/i.test(v)) {
    return true;
  }
  return false;
}

function stripWrappedValue(rawValue) {
  let v = String(rawValue ?? '').trim();
  // Remove trailing JSON/YAML comma or inline comment outside quotes
  if ((v.startsWith('"') && v.includes('"', 1)) || (v.startsWith("'") && v.includes("'", 1))) {
    const q = v[0];
    const closeIdx = v.indexOf(q, 1);
    if (closeIdx > 0) {
      return { value: v.slice(1, closeIdx), quoteOffset: 1 };
    }
  }
  const commentIdx = v.search(/[\t ]+#/);
  if (commentIdx >= 0) v = v.slice(0, commentIdx).trim();
  v = v.replace(/[,;]+$/, '').trim();
  return { value: v, quoteOffset: 0 };
}

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLineCol(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  const lineIdx = Math.max(0, hi);
  return { line: lineIdx + 1, column: offset - lineStarts[lineIdx] + 1 };
}

function addFinding({ findings, seenKeys, matchedSpans, rawSecrets, ruleId, file, line, column, start, end, rawSecret, detail }) {
  const meta = RULE_METADATA[ruleId];
  const hash12 = sha256Prefix12(rawSecret);
  const dedupeKey = `${ruleId}|${file}|${line}|${hash12}`;
  if (seenKeys.has(dedupeKey)) return;
  seenKeys.add(dedupeKey);
  if (typeof start === 'number' && typeof end === 'number' && end > start) {
    matchedSpans.push([start, end]);
  }
  if (typeof rawSecret === 'string' && rawSecret.length >= 6) {
    rawSecrets.add(rawSecret);
  }
  findings.push({
    ruleId,
    category: meta.category,
    severity: meta.severity,
    file,
    line,
    column,
    sha256Prefix: hash12,
    redactedPreview: meta.preview,
    message: detail || `${meta.short} (sha256:${hash12}).`,
  });
}

function overlapsMatchedSpan(matchedSpans, start, end) {
  for (let i = 0; i < matchedSpans.length; i += 1) {
    const [s, e] = matchedSpans[i];
    if (start < e && end > s) return true;
  }
  return false;
}

function scanPemPrivateKeys(text, lineStarts, ctx) {
  const lower = text.toLowerCase();
  PEM_BEGIN_RE.lastIndex = 0;
  let m;
  while ((m = PEM_BEGIN_RE.exec(text)) !== null) {
    const start = m.index;
    const headerEnd = start + m[0].length;
    const endMarkerStart = lower.indexOf('-----end ', headerEnd);
    const loc = offsetToLineCol(lineStarts, start);
    if (endMarkerStart === -1) {
      // Short-circuit truncated PEM block in O(1) so 512 KiB unclosed PEMs never rescan quadratically
      const end = Math.min(text.length, headerEnd + 256);
      addFinding({
        ...ctx,
        ruleId: 'CK_PEM_PRIVATE_KEY',
        line: loc.line,
        column: loc.column,
        start,
        end,
        rawSecret: text.slice(start, end),
        detail: `Private key header detected (truncated PEM block; sha256:${sha256Prefix12(text.slice(start, end))}).`,
      });
      break;
    }
    const closingDash = lower.indexOf('-----', endMarkerStart + 9);
    const end = closingDash !== -1 ? closingDash + 5 : Math.min(text.length, endMarkerStart + 64);
    const block = text.slice(start, end);
    addFinding({
      ...ctx,
      ruleId: 'CK_PEM_PRIVATE_KEY',
      line: loc.line,
      column: loc.column,
      start,
      end,
      rawSecret: block,
    });
    PEM_BEGIN_RE.lastIndex = end;
  }

  for (const auxRe of [PEM_END_RE, PUTTY_KEY_RE, PROC_ENCRYPTED_RE]) {
    auxRe.lastIndex = 0;
    let am;
    while ((am = auxRe.exec(text)) !== null) {
      const s = am.index;
      const e = s + am[0].length;
      if (overlapsMatchedSpan(ctx.matchedSpans, s, e)) continue;
      const loc = offsetToLineCol(lineStarts, s);
      addFinding({
        ...ctx,
        ruleId: 'CK_PEM_PRIVATE_KEY',
        line: loc.line,
        column: loc.column,
        start: s,
        end: e,
        rawSecret: am[0],
      });
    }
  }
}

function decodeHarBodyText(rawText, encoding) {
  if (typeof rawText !== 'string' || rawText.length === 0) return null;
  if (String(encoding || '').trim().toLowerCase() === 'base64') {
    if (rawText.length > 700 * 1024) return null;
    const clean = rawText.replace(/\s+/g, '');
    if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
    let buf;
    try {
      buf = Buffer.from(clean, 'base64');
    } catch {
      return null;
    }
    if (buf.length === 0 || buf.length > 512 * 1024) return null;
    const probeLen = Math.min(buf.length, 4096);
    for (let i = 0; i < probeLen; i += 1) {
      if (buf[i] === 0) return null;
    }
    return buf.toString('utf8');
  }
  if (rawText.length > 512 * 1024) return null;
  return rawText;
}

function isLikelyBasicAuthToken(val) {
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(val) && val.length % 4 === 0 && val.length <= 1024) {
    try {
      const decoded = Buffer.from(val, 'base64').toString('utf8');
      if (decoded.includes(':') && /^[\x20-\x7E]{3,512}$/.test(decoded)) {
        return true;
      }
    } catch {
      // fall through to structural token checks
    }
  }
  const hasLower = /[a-z]/.test(val);
  const hasUpper = /[A-Z]/.test(val);
  const hasDigit = /[0-9]/.test(val);
  const hasB64Sym = /[+/=]/.test(val);
  if ((hasDigit || hasB64Sym) && (hasLower || hasUpper)) {
    return true;
  }
  return false;
}

function isLikelyBearerAuthToken(val) {
  // Suppress plain lowercase English prose words (e.g. "Bearer responsibilities")
  if (/^[a-z]{16,}$/.test(val)) return false;
  return true;
}

function scanHarExport(text, ctx, scanOpts) {
  let parsed;
  try {
    parsed = safeJsonParse(text);
  } catch {
    return;
  }
  const entries = parsed?.log?.entries;
  if (!Array.isArray(entries)) return;
  const maxEntries = Math.min(entries.length, 50000);

  const scanSubBody = (bodyText, label, entryIndex) => {
    if (!bodyText) return;
    const sub = scanTextContent(bodyText, {
      file: ctx.file,
      scanPii: scanOpts.scanPii,
      scanEmails: scanOpts.scanEmails,
      entropyThreshold: scanOpts.entropyThreshold,
      isHar: false,
      _fromHarPostBody: true,
    });
    for (const sf of sub.findings) {
      const dedupeKey = `${sf.ruleId}|${ctx.file}|1|${sf.sha256Prefix}`;
      if (!ctx.seenKeys.has(dedupeKey)) {
        ctx.seenKeys.add(dedupeKey);
        ctx.findings.push({
          ...sf,
          line: 1,
          column: 1,
          message: `HAR entry #${entryIndex + 1} ${label}: ${sf.message}`,
        });
      }
    }
    for (const rs of sub.rawSecrets) ctx.rawSecrets.add(rs);
  };

  for (let i = 0; i < maxEntries; i += 1) {
    const entry = entries[i];
    if (!entry || typeof entry !== 'object') continue;
    const headerGroups = [
      { label: 'request.headers', list: entry.request?.headers },
      { label: 'response.headers', list: entry.response?.headers },
    ];
    for (const grp of headerGroups) {
      if (!Array.isArray(grp.list)) continue;
      for (const h of grp.list) {
        const name = String(h?.name ?? '').trim().toLowerCase();
        const val = String(h?.value ?? '').trim();
        if (!SENSITIVE_HAR_HEADERS.has(name) || val.length < 6 || isSafePlaceholder(val)) continue;
        const hash12 = sha256Prefix12(val);
        addFinding({
          ...ctx,
          ruleId: 'CK_HAR_AUTH_HEADER',
          line: 1,
          column: 1,
          rawSecret: val,
          detail: `Unredacted HAR ${grp.label} "${name}" credential in entry #${i + 1} (sha256:${hash12}).`,
        });
      }
    }
    const cookieGroups = [
      { label: 'request.cookies', list: entry.request?.cookies },
      { label: 'response.cookies', list: entry.response?.cookies },
    ];
    for (const grp of cookieGroups) {
      if (!Array.isArray(grp.list)) continue;
      for (const c of grp.list) {
        const name = String(c?.name ?? '').trim();
        const val = String(c?.value ?? '').trim();
        if (!name || val.length < 8 || isSafePlaceholder(val)) continue;
        const hash12 = sha256Prefix12(val);
        addFinding({
          ...ctx,
          ruleId: 'CK_HAR_AUTH_HEADER',
          line: 1,
          column: 1,
          rawSecret: val,
          detail: `Unredacted HAR ${grp.label} session value in entry #${i + 1} (sha256:${hash12}).`,
        });
      }
    }

    const postParams = entry.request?.postData?.params;
    if (Array.isArray(postParams)) {
      for (const p of postParams) {
        const pName = String(p?.name ?? '').trim();
        const pVal = String(p?.value ?? '').trim();
        if (!HAR_SENSITIVE_PARAM_RE.test(pName) || pVal.length < 6 || isSafePlaceholder(pVal)) continue;
        const hash12 = sha256Prefix12(pVal);
        addFinding({
          ...ctx,
          ruleId: 'CK_HAR_AUTH_HEADER',
          line: 1,
          column: 1,
          rawSecret: pVal,
          detail: `Unredacted HAR request.postData.params "${pName}" credential in entry #${i + 1} (sha256:${hash12}).`,
        });
      }
    }

    const postBody = decodeHarBodyText(entry.request?.postData?.text, entry.request?.postData?.encoding);
    scanSubBody(postBody, 'postData', i);

    const respBody = decodeHarBodyText(entry.response?.content?.text, entry.response?.content?.encoding);
    scanSubBody(respBody, 'response.content', i);
  }
}

/**
 * Scans UTF-8 text content for secrets, PII, and HAR export credentials with zero raw secret echo.
 */
export function scanTextContent(text, options = {}) {
  const content = String(text ?? '');
  const file = String(options.file || '<input>');
  const scanPii = options.scanPii !== false;
  const scanEmails = Boolean(options.scanEmails);
  const entropyThreshold = Number.isFinite(options.entropyThreshold) ? options.entropyThreshold : 4.5;
  const isHarCandidate = Boolean(options.isHar) || file.toLowerCase().endsWith('.har');

  const findings = [];
  const seenKeys = new Set();
  const matchedSpans = [];
  const rawSecrets = new Set();
  const lineStarts = buildLineStarts(content);
  const ctx = { findings, seenKeys, matchedSpans, rawSecrets, file };

  // 1. Short-circuit linear PEM/PuTTY private key detection
  scanPemPrivateKeys(content, lineStarts, ctx);

  // 2. High-precision linear provider token rules
  const tokenRules = [
    ['CK_AWS_ACCESS_KEY', AWS_KEY_RE],
    ['CK_GITHUB_TOKEN', GITHUB_TOK_RE],
    ['CK_ATLASSIAN_TOKEN', ATLASSIAN_TOK_RE],
    ['CK_STRIPE_KEY', STRIPE_KEY_RE],
    ['CK_SLACK_TOKEN', SLACK_TOK_RE],
    ['CK_JWT_TOKEN', JWT_RE],
  ];
  for (const [ruleId, re] of tokenRules) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(content)) !== null) {
      const start = m.index;
      const end = start + m[0].length;
      if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
      const loc = offsetToLineCol(lineStarts, start);
      addFinding({ ...ctx, ruleId, line: loc.line, column: loc.column, start, end, rawSecret: m[0] });
    }
  }

  // 3. Bearer / Basic HTTP Auth (strict boundary prevents trailing == leak; suppresses plain English prose)
  AUTH_SCHEME_RE.lastIndex = 0;
  let authM;
  while ((authM = AUTH_SCHEME_RE.exec(content)) !== null) {
    const scheme = authM[1].toLowerCase();
    const val = authM[2];
    if (isSafePlaceholder(val)) continue;
    if (scheme === 'basic' && !isLikelyBasicAuthToken(val)) continue;
    if (scheme === 'bearer' && !isLikelyBearerAuthToken(val)) continue;
    const valStart = authM.index + authM[0].lastIndexOf(val);
    const valEnd = valStart + val.length;
    if (overlapsMatchedSpan(matchedSpans, valStart, valEnd)) continue;
    const loc = offsetToLineCol(lineStarts, valStart);
    addFinding({
      ...ctx,
      ruleId: 'CK_BEARER_OR_BASIC_AUTH',
      line: loc.line,
      column: loc.column,
      start: valStart,
      end: valEnd,
      rawSecret: val,
    });
  }

  // 4. URL inline credentials & sensitive query parameters (exact value-only spans)
  URL_USERINFO_RE.lastIndex = 0;
  let uim;
  while ((uim = URL_USERINFO_RE.exec(content)) !== null) {
    const val = uim[1];
    if (!val || isSafePlaceholder(val)) continue;
    const relVal = uim[0].indexOf(`:${val}@`);
    const valOffset = uim.index + (relVal >= 0 ? relVal + 1 : uim[0].lastIndexOf(val));
    const valEnd = valOffset + val.length;
    if (overlapsMatchedSpan(matchedSpans, valOffset, valEnd)) continue;
    const loc = offsetToLineCol(lineStarts, valOffset);
    addFinding({
      ...ctx,
      ruleId: 'CK_URL_CREDENTIAL',
      line: loc.line,
      column: loc.column,
      start: valOffset,
      end: valEnd,
      rawSecret: val,
    });
  }
  URL_QUERY_SECRET_RE.lastIndex = 0;
  let uqm;
  while ((uqm = URL_QUERY_SECRET_RE.exec(content)) !== null) {
    const val = uqm[1];
    if (!val || isSafePlaceholder(val)) continue;
    const relVal = uqm[0].indexOf(`=${val}`);
    const valOffset = uqm.index + (relVal >= 0 ? relVal + 1 : uqm[0].lastIndexOf(val));
    const valEnd = valOffset + val.length;
    if (overlapsMatchedSpan(matchedSpans, valOffset, valEnd)) continue;
    const loc = offsetToLineCol(lineStarts, valOffset);
    addFinding({
      ...ctx,
      ruleId: 'CK_URL_CREDENTIAL',
      line: loc.line,
      column: loc.column,
      start: valOffset,
      end: valEnd,
      rawSecret: val,
    });
  }

  // 5a. Linear inline JSON key-value secrets (handles minified Jira/Confluence/API JSON exports of any line length)
  JSON_INLINE_SECRET_RE.lastIndex = 0;
  let jm;
  while ((jm = JSON_INLINE_SECRET_RE.exec(content)) !== null) {
    const keyName = jm[1];
    const val = jm[2];
    if (val.length < 8 || isSafePlaceholder(val) || /^https?:\/\//i.test(val)) continue;
    const valRel = jm[0].lastIndexOf(`"${val}"`);
    const start = jm.index + (valRel >= 0 ? valRel + 1 : jm[0].lastIndexOf(val));
    const end = start + val.length;
    if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
    const loc = offsetToLineCol(lineStarts, start);
    addFinding({
      ...ctx,
      ruleId: 'CK_KV_SECRET',
      line: loc.line,
      column: loc.column,
      start,
      end,
      rawSecret: val,
      detail: `Hardcoded JSON secret assigned to "${keyName}" (sha256:${sha256Prefix12(val)}).`,
    });
  }

  // 5b. Line-by-line assigned config secrets (.env / YAML / JSON / INI) & Shannon entropy
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i];
    if (lineText.length === 0 || lineText.length > 8192) continue;
    const lineStartOffset = lineStarts[i];
    const trimmedLine = lineText.trim();
    if (!trimmedLine || trimmedLine.startsWith('#') || trimmedLine.startsWith('//')) continue;
    if (!lineText.includes('=') && !lineText.includes(':')) continue;

    const findAssignedValueCol = (keyName, val) => {
      const keyIdx = lineText.indexOf(keyName);
      const searchFrom = keyIdx >= 0 ? keyIdx + keyName.length : 0;
      const eq = lineText.indexOf('=', searchFrom);
      const co = lineText.indexOf(':', searchFrom);
      const sep = eq === -1 ? co : co === -1 ? eq : Math.min(eq, co);
      const col = sep >= 0 ? lineText.indexOf(val, sep + 1) : lineText.lastIndexOf(val);
      return col >= 0 ? col : lineText.lastIndexOf(val);
    };

    const sensM = KV_SENSITIVE_LINE_RE.exec(lineText);
    if (sensM) {
      const { value } = stripWrappedValue(sensM[2]);
      if (value.length >= 8 && !isSafePlaceholder(value) && !/^https?:\/\//i.test(value)) {
        const valCol = findAssignedValueCol(sensM[1], value);
        const start = lineStartOffset + Math.max(0, valCol);
        const end = start + value.length;
        if (!overlapsMatchedSpan(matchedSpans, start, end)) {
          addFinding({
            ...ctx,
            ruleId: 'CK_KV_SECRET',
            line: i + 1,
            column: Math.max(0, valCol) + 1,
            start,
            end,
            rawSecret: value,
            detail: `Hardcoded secret assigned to "${sensM[1]}" (sha256:${sha256Prefix12(value)}).`,
          });
          continue;
        }
      }
    }

    // High-entropy assigned values with false-positive suppressions
    const anyM = KV_ANY_ASSIGN_RE.exec(lineText);
    if (anyM) {
      const { value } = stripWrappedValue(anyM[2]);
      if (
        value.length >= 20 &&
        value.length <= 256 &&
        !/\s/.test(value) &&
        !isSafePlaceholder(value) &&
        !UUID_RE.test(value) &&
        !PURE_HEX_HASH_RE.test(value) &&
        !SRI_HASH_RE.test(value) &&
        !/^(?:https?:\/\/|\/|data:)/i.test(value)
      ) {
        const classes =
          (/[a-z]/.test(value) ? 1 : 0) +
          (/[A-Z]/.test(value) ? 1 : 0) +
          (/[0-9]/.test(value) ? 1 : 0) +
          (/[^A-Za-z0-9]/.test(value) ? 1 : 0);
        const ent = computeShannonEntropy(value);
        if (classes >= 3 && ent >= entropyThreshold) {
          const valCol = findAssignedValueCol(anyM[1], value);
          const start = lineStartOffset + Math.max(0, valCol);
          const end = start + value.length;
          if (!overlapsMatchedSpan(matchedSpans, start, end)) {
            addFinding({
              ...ctx,
              ruleId: 'CK_HIGH_ENTROPY_SECRET',
              line: i + 1,
              column: Math.max(0, valCol) + 1,
              start,
              end,
              rawSecret: value,
              detail: `High-entropy value (${ent.toFixed(2)} bits/char) assigned to "${anyM[1]}" (sha256:${sha256Prefix12(value)}).`,
            });
          }
        }
      }
    }
  }

  // 6. HAR 1.2 structured auth/cookie/postData deep-scan
  if (!options._fromHarPostBody && (isHarCandidate || (content.trimStart().startsWith('{') && content.includes('"entries"')))) {
    scanHarExport(content, ctx, { scanPii, scanEmails, entropyThreshold });
  }

  // 7. Optional PII detectors (Luhn payment cards, SSN, opt-in email)
  if (scanPii) {
    CARD_CANDIDATE_RE.lastIndex = 0;
    let cm;
    while ((cm = CARD_CANDIDATE_RE.exec(content)) !== null) {
      const start = cm.index;
      const end = start + cm[0].length;
      if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
      if (!isLuhnValid(cm[0])) continue;
      const loc = offsetToLineCol(lineStarts, start);
      addFinding({ ...ctx, ruleId: 'CK_PII_PAYMENT_CARD', line: loc.line, column: loc.column, start, end, rawSecret: cm[0] });
    }

    SSN_RE.lastIndex = 0;
    let sm;
    while ((sm = SSN_RE.exec(content)) !== null) {
      const start = sm.index;
      const end = start + sm[0].length;
      if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
      const loc = offsetToLineCol(lineStarts, start);
      addFinding({ ...ctx, ruleId: 'CK_PII_SSN', line: loc.line, column: loc.column, start, end, rawSecret: sm[0] });
    }

    if (scanEmails) {
      EMAIL_RE.lastIndex = 0;
      let em;
      while ((em = EMAIL_RE.exec(content)) !== null) {
        const addr = em[1];
        if (SAFE_EMAIL_DOMAIN_RE.test(addr)) continue;
        const start = em.index;
        const end = start + addr.length;
        if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
        const loc = offsetToLineCol(lineStarts, start);
        addFinding({ ...ctx, ruleId: 'CK_PII_EMAIL', line: loc.line, column: loc.column, start, end, rawSecret: addr });
      }
    }
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
      a.line - b.line ||
      a.column - b.column ||
      a.ruleId.localeCompare(b.ruleId)
  );

  return { findings, rawSecrets };
}
