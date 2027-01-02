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

export const MAX_JSON_DEPTH = 32;
export const MAX_PEM_CONSUME_CHARS = 8192;
export const DEFAULT_FINGERPRINT_DOMAIN_KEY = 'revclamp-cordonkey-fingerprint-v1';
export const MAX_CUSTOM_REGEX_LEN = 160;
export const MAX_CUSTOM_REGEX_QUANTIFIERS = 6;
export const MAX_CUSTOM_REGEX_UNBOUNDED = 2;
export const MAX_CUSTOM_REGEX_REPEAT = 256;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const OWASP_FORMULA_RE =
  /^[\s\p{Cf}\u0000-\u001F\u007F-\u009F\u00AD\u034F\u115F\u1160\u180E\u200B-\u200F\u2060\u2800\u3164\uFEFF\uFFA0]*[=+\-@|\t\r\n\u2212\uFE62\uFE63\uFE66\uFE6B\uFF1D\uFF0B\uFF0D\uFF20\uFF5C]/u;

const INVISIBLE_FORMAT_RE = /[\p{Cf}\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]+/gu;
const HAS_INVISIBLE_FORMAT_RE = /[\p{Cf}\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]/u;
const UNSAFE_CONTROL_AND_SURROGATE_RE =
  /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u200E\u200F\u202A-\u202E\u2066-\u2069]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

export function toSafeString(v) {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

export function stripInvisibleUnicode(raw) {
  const s = toSafeString(raw);
  if (!HAS_INVISIBLE_FORMAT_RE.test(s)) return s;
  return s.replace(INVISIBLE_FORMAT_RE, '');
}

export function stripControlAndSurrogates(val) {
  return toSafeString(val).replace(UNSAFE_CONTROL_AND_SURROGATE_RE, '');
}

export function isBinaryOrNonUtf8Buffer(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes || []);
  if (bytes.length >= 2) {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return true;
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return true;
  }
  if (bytes.length >= 4 && bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0xfe && bytes[3] === 0xff) {
    return true;
  }
  if (bytes.includes(0)) return true;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return false;
  } catch {
    return true;
  }
}

// Assemble sensitive marker regexes dynamically so static secret scanners have zero false positives on source code.
const PEM_DASH = '-----';
const PEM_WS = '(?:\\s|\\\\[rn])+';
const PEM_WS_OPT = '(?:\\s|\\\\[rn])*';
const PEM_WORD = '[A-Z0-9_]{1,24}(?:-[A-Z0-9_]{1,12}){0,2}';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN${PEM_WS}(?:${PEM_WORD}${PEM_WS}){0,3}PRIVATE(?:\\s|\\\\[rn]|[_-])+KEY(?:${PEM_WS}${PEM_WORD}){0,2}${PEM_WS_OPT}${PEM_DASH}`,
  'gi'
);
const PEM_END_RE = new RegExp(
  `${PEM_DASH}END${PEM_WS}(?:${PEM_WORD}${PEM_WS}){0,3}PRIVATE(?:\\s|\\\\[rn]|[_-])+KEY(?:${PEM_WS}${PEM_WORD}){0,2}${PEM_WS_OPT}${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:'].join(''), 'gi');
const PROC_ENCRYPTED_RE = /Proc-Type:[\t ]*4,[\t ]*ENCRYPTED/gi;

const AWS_KEY_RE = new RegExp(`(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`, 'g');
const AWS_SECRET_ACCESS_KEY_RE =
  /(?<![A-Za-z0-9_])aws_?secret_?(?:access_?)?key["']?[\t ]*[:=][\t ]*["']?([A-Za-z0-9/+=]{20,80})["']?(?![A-Za-z0-9/+=])/gi;
const GITHUB_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{30,255}|${['github', '_pat_'].join('')}[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])`,
  'g'
);
const ATLASSIAN_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,512}(?![A-Za-z0-9._:+/-])`, 'g');
const STRIPE_KEY_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')}|${['wh', 'sec_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])`,
  'g'
);
const SLACK_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['xo', 'x'].join('')}[baprs]-[A-Za-z0-9-]{16,255})(?![A-Za-z0-9_-])`, 'g');
export const KEYED_HMAC_RULE_IDS = new Set([
  'CK_KV_SECRET',
  'CK_HAR_AUTH_HEADER',
  'CK_URL_CREDENTIAL',
]);

const LIVE_VENDOR_PREFIX_RE = new RegExp(
  `(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')}|${['wh', 'sec_'].join('')}|${['AK', 'IA'].join('')}[0-9A-Z]{8,}|${['AS', 'IA'].join('')}[0-9A-Z]{8,}|(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_|${['github', '_pat_'].join('')}|${['xo', 'x'].join('')}[baprs]-|${['AT', 'ATT3x'].join('')}|${PEM_DASH}BEGIN(?:\\s|\\\\[rn])+(?:${PEM_WORD}(?:\\s|\\\\[rn])+){0,3}PRIVATE|${['PuTTY', '-User-Key-File-'].join('')})`,
  'i'
);

function isJwtBase64UrlCode(ch) {
  return (
    (ch >= 48 && ch <= 57) ||
    (ch >= 65 && ch <= 90) ||
    (ch >= 97 && ch <= 122) ||
    ch === 45 ||
    ch === 95
  );
}

// Strictly linear O(n) scan equivalent to /eyJ[A-Za-z0-9_-]{8,4096}\.eyJ/i without backtracking.
function hasJwtPrefix(raw) {
  if (raw.length < 15 || !raw.includes('.')) return false;
  let runStart = -1;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (isJwtBase64UrlCode(ch)) {
      if (runStart === -1) runStart = i;
      continue;
    }
    if (ch === 46 && runStart !== -1 && i - runStart >= 11 && i + 3 < raw.length) {
      const next = raw.slice(i + 1, i + 4).toLowerCase();
      if (next === 'eyj') {
        const winStart = Math.max(runStart, i - 4099);
        if (raw.slice(winStart, i - 8).toLowerCase().includes('eyj')) {
          return true;
        }
      }
    }
    runStart = -1;
  }
  return false;
}

function hasLiveVendorPrefix(value) {
  return LIVE_VENDOR_PREFIX_RE.test(value) || hasJwtPrefix(value);
}

// Bounded linear 3-part JWT pattern (disjoint char class from '.' -> zero backtracking)
const JWT_RE = /(?<![0-9A-Za-z_-])eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{12,8192}(?![0-9A-Za-z_-])/g;

// Case-insensitive unbounded Bearer; case-sensitive entropy-gated Basic (zero prose FP)
const BEARER_AUTH_RE = /\bBearer[\t ]+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])/gi;
const BASIC_AUTH_RE =
  /\b[Bb]asic[\t ]+((?=[A-Za-z0-9+/=]*(?:[0-9+/=]|[a-z][A-Z]|[A-Z][a-z][A-Z]))[A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])/g;

// Strictly linear URL authority scan; userinfo parsed in JS with lastIndexOf('@') for '@' in passwords.
const URL_AUTHORITY_RE =
  /(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp):\/\/([^/\s"'<>?#\r\n]+)/gi;
const URL_QUERY_SECRET_RE =
  /[?&](?:token|access_token|api_key|apikey|secret|client_secret|auth|password|passwd|sig|x-amz-security-token|x-amz-signature)=([^&\s"'<>#\r\n]{6,512})/gi;
const SAS_SEGMENT_RE = /[^\s"'<>#]+/g;
const SAS_SV_RE = /(?:^|[?&:=])sv=\d{4}-\d{2}-\d{2}(?:&|$)/i;
const SAS_SIG_RE = /(?:^|[?&:=])sig=([^&\s"'<>#\r\n]{6,512})/i;

const KV_SENSITIVE_LINE_RE =
  /^\s*(?:export[\t ]+)?["']?([A-Za-z0-9_.-]{0,64}(?:api_?key|secret_?key|access_?key|client_?secret|auth_?token|access_?token|refresh_?token|private_?key|signing_?key|webhook_?secret|db_?pass(?:word)?|database_?password|passwd|password|pwd|(?<![A-Za-z])pass(?![A-Za-z])|secret|token|bearer)[A-Za-z0-9_.-]{0,64})["']?[\t ]*[:=][\t ]*([^\r\n]*)$/i;

const JSON_INLINE_SECRET_RE =
  /"([A-Za-z0-9_.-]{0,40}(?:api_?key|secret_?key|access_?key|client_?secret|auth_?token|access_?token|refresh_?token|private_?key|signing_?key|webhook_?secret|db_?pass(?:word)?|database_?password|passwd|password|pwd|secret|token)[A-Za-z0-9_.-]{0,40})"[\t ]*:[\t ]*"((?:[^"\\\r\n]|\\.){6,512})"/gi;

const HAR_SENSITIVE_PARAM_RE =
  /(?:password|passwd|secret|token|api_?key|client_?secret|auth|session|cookie|ssn|card)/i;

const KV_ANY_ASSIGN_RE = /^\s*(?:export[\t ]+)?["']?([A-Za-z0-9_.-]{2,80})["']?[\t ]*[:=][\t ]*([^\r\n]*)$/;

const HYPHEN_OR_PLAIN_CARD_RE =
  /(?<![0-9])(?:\d{13,19}|\d{4}(?:-\d{4}){2,3}(?:-\d{1,3})?|\d{4}-\d{6}-\d{5})(?![0-9])/g;
const SPACE_CARD_RE =
  /(?<![0-9])(?:\d{4} \d{4} \d{4} \d{4}|\d{4} \d{6} \d{5}|\d{4} \d{4} \d{4} \d{1,3})(?![0-9])/g;
const SSN_RE = /(?<![0-9-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9-])/g;
const EMAIL_RE = /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,4}\.[A-Za-z]{2,24}|[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}\.[A-Za-z]{2,24})(?![A-Za-z0-9._%+-])/g;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;
const SRI_HASH_RE = /^sha(?:256|384|512)-[A-Za-z0-9+/=]{32,128}$/i;
const SAFE_EMAIL_DOMAIN_RE = /(?:@example\.(?:com|org|net)|@localhost|@users\.noreply\.github\.com|@test\.local)$/i;

function assertRawJsonDepthWithinLimit(raw, maxAllowed = MAX_JSON_DEPTH) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === 92) {
        escaped = true;
      } else if (ch === 34) {
        inString = false;
      }
      continue;
    }
    if (ch === 34) {
      inString = true;
    } else if (ch === 123 || ch === 91) {
      depth += 1;
      if (depth > maxAllowed) {
        const err = new Error(`JSON nesting depth exceeds safety ceiling (${maxAllowed}).`);
        err.code = 'ERR_JSON_DEPTH';
        throw err;
      }
    } else if (ch === 125 || ch === 93) {
      depth = Math.max(0, depth - 1);
    }
  }
}

export function safeJsonParse(rawText) {
  const str = toSafeString(rawText);
  assertRawJsonDepthWithinLimit(str, MAX_JSON_DEPTH);
  const parsed = JSON.parse(str, (key, value) => {
    if (UNSAFE_KEYS.has(key)) return undefined;
    return value;
  });

  function cloneClean(node, depth) {
    if (depth > MAX_JSON_DEPTH) {
      const err = new Error(`JSON nesting depth exceeds safety ceiling (${MAX_JSON_DEPTH}).`);
      err.code = 'ERR_JSON_DEPTH';
      throw err;
    }
    if (node === null || typeof node !== 'object') return node;
    if (Array.isArray(node)) {
      return node.map((item) => cloneClean(item, depth + 1));
    }
    const clean = Object.create(null);
    for (const k of Object.keys(node)) {
      if (UNSAFE_KEYS.has(k)) continue;
      clean[k] = cloneClean(node[k], depth + 1);
    }
    return clean;
  }

  return cloneClean(parsed, 0);
}

export function sha256Prefix12(rawValue) {
  return crypto.createHash('sha256').update(String(rawValue), 'utf8').digest('hex').slice(0, 12);
}

/**
 * Deterministic zero-write keyed HMAC-SHA256 prefix for PII, config, HAR, URL, and custom-policy
 * findings. Defaults to the domain-separated CordonKey key (matching CordonKey CLI Pro) so
 * SARIF partialFingerprints and Pro policy waivers remain stable across CI runs.
 */
export function hmacSha256Prefix12(rawValue, saltHexOrBuf) {
  const key = saltHexOrBuf
    ? Buffer.isBuffer(saltHexOrBuf)
      ? saltHexOrBuf
      : Buffer.from(String(saltHexOrBuf), 'utf8')
    : Buffer.from(DEFAULT_FINGERPRINT_DOMAIN_KEY, 'utf8');
  return crypto.createHmac('sha256', key).update(toSafeString(rawValue), 'utf8').digest('hex').slice(0, 12);
}

/**
 * Static ReDoS validator for user-supplied Pro custom policy regexes.
 * Rejects backreferences, lookarounds, nested quantifiers, quantified alternations,
 * consecutive quantified atoms, > 6 total quantifiers, > 2 unbounded quantifiers, and > 160 chars.
 */
export function validateSafeCustomRegex(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > MAX_CUSTOM_REGEX_LEN) {
    return { ok: false, reason: `Custom regex must be 1..${MAX_CUSTOM_REGEX_LEN} chars` };
  }

  const makeFrame = () => ({
    hasQuantifier: false,
    hasAlt: false,
    prevAtomQuantified: false,
    curAtomExists: false,
    curAtomQuantified: false,
    curAtomLazy: false,
  });

  const stack = [makeFrame()];
  let inClass = false;
  let totalQuantifiers = 0;
  let unboundedQuantifiers = 0;

  const beginAtom = (frame) => {
    if (frame.curAtomExists) {
      frame.prevAtomQuantified = frame.curAtomQuantified;
    }
    frame.curAtomExists = true;
    frame.curAtomQuantified = false;
    frame.curAtomLazy = false;
  };

  const applyQuantifier = (frame, isUnbounded) => {
    if (!frame.curAtomExists) {
      return { ok: false, reason: 'Quantifier without preceding atom forbidden' };
    }
    if (frame.curAtomQuantified) {
      return { ok: false, reason: 'Adjacent quantifiers forbidden' };
    }
    if (frame.prevAtomQuantified) {
      return { ok: false, reason: 'Consecutive quantified atoms forbidden' };
    }
    totalQuantifiers += 1;
    if (totalQuantifiers > MAX_CUSTOM_REGEX_QUANTIFIERS) {
      return { ok: false, reason: `Custom regex exceeds ${MAX_CUSTOM_REGEX_QUANTIFIERS} quantifiers` };
    }
    if (isUnbounded) {
      unboundedQuantifiers += 1;
      if (unboundedQuantifiers > MAX_CUSTOM_REGEX_UNBOUNDED) {
        return { ok: false, reason: `Custom regex exceeds ${MAX_CUSTOM_REGEX_UNBOUNDED} unbounded quantifiers` };
      }
    }
    frame.hasQuantifier = true;
    frame.curAtomQuantified = true;
    frame.curAtomLazy = false;
    return { ok: true };
  };

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    const top = stack[stack.length - 1];

    if (ch === '\\') {
      const next = pattern[i + 1];
      if (!next) return { ok: false, reason: 'Trailing backslash' };
      if (!inClass && /[1-9]/.test(next)) return { ok: false, reason: 'Backreferences forbidden' };
      if (!inClass) beginAtom(top);
      i += 1;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      beginAtom(top);
      inClass = true;
      continue;
    }
    if (ch === '|') {
      top.hasAlt = true;
      top.prevAtomQuantified = false;
      top.curAtomExists = false;
      top.curAtomQuantified = false;
      top.curAtomLazy = false;
      continue;
    }
    if (ch === '(') {
      if (pattern[i + 1] === '?') {
        const mod = pattern[i + 2];
        if (mod !== ':') {
          return { ok: false, reason: 'Lookaround or special group syntax forbidden' };
        }
        i += 2;
      }
      beginAtom(top);
      stack.push(makeFrame());
      continue;
    }
    if (ch === ')') {
      if (stack.length <= 1) return { ok: false, reason: 'Unbalanced parenthesis' };
      const grp = stack.pop();
      const parent = stack[stack.length - 1];
      const nextCh = pattern[i + 1];
      if (nextCh === '+' || nextCh === '*' || nextCh === '{' || nextCh === '?') {
        if (grp.hasQuantifier || grp.hasAlt) {
          return { ok: false, reason: 'Nested quantifier or quantified alternation forbidden' };
        }
      }
      if (grp.hasQuantifier) {
        parent.hasQuantifier = true;
      }
      continue;
    }
    if (ch === '+' || ch === '*') {
      const qRes = applyQuantifier(top, true);
      if (!qRes.ok) return qRes;
      continue;
    }
    if (ch === '?') {
      if (top.curAtomQuantified && !top.curAtomLazy) {
        top.curAtomLazy = true;
        continue;
      }
      const qRes = applyQuantifier(top, false);
      if (!qRes.ok) return qRes;
      continue;
    }
    if (ch === '{') {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(pattern.slice(i));
      if (m) {
        const minRep = Number(m[1]);
        const hasComma = m[0].includes(',');
        const hasMax = m[2] !== undefined && m[2].length > 0;
        const maxRep = hasMax ? Number(m[2]) : null;
        if (minRep > MAX_CUSTOM_REGEX_REPEAT || (hasMax && (maxRep > MAX_CUSTOM_REGEX_REPEAT || maxRep < minRep))) {
          return { ok: false, reason: `Repeat bounds must stay within 0..${MAX_CUSTOM_REGEX_REPEAT}` };
        }
        const isUnbounded = hasComma && !hasMax;
        const qRes = applyQuantifier(top, isUnbounded);
        if (!qRes.ok) return qRes;
        i += m[0].length - 1;
        continue;
      }
    }
    if (ch === '^' || ch === '$') {
      continue;
    }
    beginAtom(top);
  }
  if (inClass || stack.length !== 1) {
    return { ok: false, reason: 'Unclosed group or character class' };
  }
  try {
    const regex = new RegExp(pattern, 'g');
    return { ok: true, regex };
  } catch (err) {
    return { ok: false, reason: err.message };
  }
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
  const raw = toSafeString(digitsStr);
  let digits = '';
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw.charCodeAt(i);
    if (c === 32 || c === 45) continue;
    if (c < 48 || c > 57) return false;
    digits += raw[i];
  }
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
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

function isTemplateEnvPlaceholder(rawVal) {
  const v = stripInvisibleUnicode(rawVal).trim();
  if (!v) return true;
  if (hasLiveVendorPrefix(v)) return false;
  if (/^\$\{\{[^{}]{1,120}\}\}$/.test(v)) return true;
  if (/^\{\{[^{}]{1,120}\}\}$/.test(v)) return true;
  if (/^\$\{[^{}\s]{1,120}\}$/.test(v)) return true;
  if (/^\$[A-Z_][A-Z0-9_]{1,80}$/.test(v)) return true;
  if (/^<[^<>\r\n]{1,80}>$/.test(v)) return true;
  if (/^\[REDACTED(?:[:_][A-Z0-9_]+)?\]$/i.test(v)) return true;
  if (/^\*{3,}$/.test(v)) return true;
  return false;
}

export function isSafePlaceholder(rawVal) {
  const v = stripInvisibleUnicode(rawVal).trim();
  if (!v) return true;
  if (hasLiveVendorPrefix(v)) return false;
  if (isTemplateEnvPlaceholder(v)) return true;
  if (/^(?:YOUR|REPLACE_WITH|INSERT|ENTER)_[A-Z_]{2,64}$/.test(v)) return true;
  if (
    /^(?:PLACEHOLDER|CHANGEME|CHANGE_ME|REPLACE_ME|DUMMY|FAKE|EXAMPLE|TEST|TODO|TBD|NONE|NULL|TRUE|FALSE|UNDEFINED)$/i.test(
      v
    )
  ) {
    return true;
  }
  return false;
}

function stripWrappedValue(rawValue) {
  let v = toSafeString(rawValue).trim();
  // Remove trailing JSON/YAML comma or inline comment outside quotes
  if (v.startsWith('"') || v.startsWith("'")) {
    const q = v[0];
    let closeIdx = -1;
    if (q === '"') {
      for (let k = 1; k < v.length; k += 1) {
        if (v[k] === '\\') {
          k += 1;
          continue;
        }
        if (v[k] === q) {
          closeIdx = k;
          break;
        }
      }
    } else {
      closeIdx = v.indexOf(q, 1);
    }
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

function addFinding({
  findings,
  seenKeys,
  matchedSpans,
  rawSecrets,
  piiSalt,
  fingerprintKey,
  ruleId,
  file,
  line,
  column,
  start,
  end,
  rawSecret,
  detail,
  customMeta,
}) {
  const meta = customMeta || RULE_METADATA[ruleId];
  const isPii =
    ruleId.startsWith('CK_PII_') ||
    String(meta.category || '').startsWith('pii');
  const usesKeyedHmac = isPii || KEYED_HMAC_RULE_IDS.has(ruleId) || Boolean(customMeta);
  const resolvedKey = isPii
    ? typeof piiSalt === 'function'
      ? piiSalt()
      : piiSalt
    : typeof fingerprintKey === 'function'
      ? fingerprintKey()
      : fingerprintKey;
  const hash12 = usesKeyedHmac ? hmacSha256Prefix12(rawSecret, resolvedKey) : sha256Prefix12(rawSecret);
  const hashLabel = usesKeyedHmac ? 'hmac-sha256' : 'sha256';
  const dedupeKey = `${ruleId}|${file}|${line}|${hash12}`;
  if (seenKeys.has(dedupeKey)) return;
  seenKeys.add(dedupeKey);
  if (typeof start === 'number' && typeof end === 'number' && end > start) {
    matchedSpans.push([start, end, SEVERITY_RANK[meta.severity] || 0]);
  }
  if (typeof rawSecret === 'string' && rawSecret.length >= 6) {
    rawSecrets.add(rawSecret);
  }
  const message =
    typeof detail === 'function'
      ? detail(hashLabel, hash12)
      : detail || `${meta.short} (${hashLabel}:${hash12}).`;
  findings.push({
    ruleId,
    category: meta.category,
    severity: meta.severity,
    file,
    line,
    column,
    sha256Prefix: hash12,
    redactedPreview: meta.preview,
    message,
  });
}

function overlapsMatchedSpan(matchedSpans, start, end, ruleId = '') {
  const reqRank = ruleId && Object.hasOwn(RULE_METADATA, ruleId) ? SEVERITY_RANK[RULE_METADATA[ruleId].severity] || 0 : 0;
  for (let i = 0; i < matchedSpans.length; i += 1) {
    const [s, e, rank = 0] = matchedSpans[i];
    if (start < e && end > s && rank >= reqRank) return true;
  }
  return false;
}

function scanPemPrivateKeys(text, ctx) {
  const hasPrivate = /private/i.test(text);
  const mapSpan = ctx.mapSpan;
  if (hasPrivate) {
    PEM_BEGIN_RE.lastIndex = 0;
    let endScanInit = false;
    let nextEnd = null;
    let m;
    while ((m = PEM_BEGIN_RE.exec(text)) !== null) {
      const start = m.index;
      const headerEnd = start + m[0].length;
      if (!endScanInit) {
        PEM_END_RE.lastIndex = headerEnd;
        nextEnd = PEM_END_RE.exec(text);
        endScanInit = true;
      } else {
        while (nextEnd !== null && nextEnd.index < headerEnd) {
          PEM_END_RE.lastIndex = Math.max(PEM_END_RE.lastIndex, headerEnd);
          nextEnd = PEM_END_RE.exec(text);
        }
      }
      const [origStart, origEndTrunc] = mapSpan(start, nextEnd === null ? Math.min(text.length, headerEnd + 256) : nextEnd.index + nextEnd[0].length);
      const loc = offsetToLineCol(ctx.origLineStarts, origStart);
      if (nextEnd === null) {
        // Short-circuit truncated PEM block in O(1) so 512 KiB unclosed PEMs never rescan quadratically
        const end = Math.min(text.length, headerEnd + 256);
        const snippet = text.slice(start, end);
        if (!overlapsMatchedSpan(ctx.matchedSpans, origStart, origEndTrunc, 'CK_PEM_PRIVATE_KEY')) {
          captureOrigRawSlice(ctx, origStart, origEndTrunc);
          addFinding({
            ...ctx,
            ruleId: 'CK_PEM_PRIVATE_KEY',
            line: loc.line,
            column: loc.column,
            start: origStart,
            end: origEndTrunc,
            rawSecret: snippet,
            detail: `Private key header detected (truncated PEM block; sha256:${sha256Prefix12(snippet)}).`,
          });
        }
        break;
      }
      const end = nextEnd.index + nextEnd[0].length;
      const block = text.slice(start, end);
      if (!overlapsMatchedSpan(ctx.matchedSpans, origStart, origEndTrunc, 'CK_PEM_PRIVATE_KEY')) {
        captureOrigRawSlice(ctx, origStart, origEndTrunc);
        addFinding({
          ...ctx,
          ruleId: 'CK_PEM_PRIVATE_KEY',
          line: loc.line,
          column: loc.column,
          start: origStart,
          end: origEndTrunc,
          rawSecret: block,
        });
      }
      PEM_BEGIN_RE.lastIndex = end;
    }

    for (const auxRe of [PEM_END_RE, PUTTY_KEY_RE, PROC_ENCRYPTED_RE]) {
      auxRe.lastIndex = 0;
      let am;
      while ((am = auxRe.exec(text)) !== null) {
        const [s, e] = mapSpan(am.index, am.index + am[0].length);
        if (overlapsMatchedSpan(ctx.matchedSpans, s, e, 'CK_PEM_PRIVATE_KEY')) continue;
        const loc = offsetToLineCol(ctx.origLineStarts, s);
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
    return;
  }

  if (/putty|proc-type/i.test(text)) {
    for (const auxRe of [PUTTY_KEY_RE, PROC_ENCRYPTED_RE]) {
      auxRe.lastIndex = 0;
      let am;
      while ((am = auxRe.exec(text)) !== null) {
        const [s, e] = mapSpan(am.index, am.index + am[0].length);
        if (overlapsMatchedSpan(ctx.matchedSpans, s, e, 'CK_PEM_PRIVATE_KEY')) continue;
        const loc = offsetToLineCol(ctx.origLineStarts, s);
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
}

function decodeHarBodyText(rawText, encoding, onTruncated) {
  if (typeof rawText !== 'string' || rawText.length === 0) return null;
  if (String(encoding || '').trim().toLowerCase() === 'base64') {
    if (rawText.length > 700 * 1024) {
      if (onTruncated) onTruncated('base64 body exceeds 700 KiB limit');
      return null;
    }
    const clean = rawText.replace(/\s+/g, '');
    if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
    let buf;
    try {
      buf = Buffer.from(clean, 'base64');
    } catch {
      return null;
    }
    if (buf.length === 0) return null;
    if (buf.length > 512 * 1024) {
      if (onTruncated) onTruncated('decoded base64 body exceeds 512 KiB limit');
      return null;
    }
    const probeLen = Math.min(buf.length, 4096);
    for (let i = 0; i < probeLen; i += 1) {
      if (buf[i] === 0) return null;
    }
    return buf.toString('utf8');
  }
  if (rawText.length > 512 * 1024) {
    if (onTruncated) onTruncated('body exceeds 512 KiB limit');
    return null;
  }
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
  // Suppress plain lowercase, TitleCase, and hyphenated English prose words
  if (/^[a-z]{12,}$/.test(val)) return false;
  if (/^[A-Z][a-z]{11,}$/.test(val)) return false;
  if (/^[A-Za-z]+(?:-[A-Za-z]+)+$/.test(val)) {
    const segs = val.split('-');
    if (segs.every((seg) => /^[a-z]+$|^[A-Z]+$|^[A-Z][a-z]+$/.test(seg))) {
      return false;
    }
  }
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
  if (entries.length > maxEntries && ctx.notices) {
    ctx.notices.push(`HAR export "${ctx.file}" contains ${entries.length} entries; stopped after ${maxEntries} entries ceiling.`);
  }

  const scanSubBody = (bodyText, label, entryIndex) => {
    if (!bodyText) return;
    const sub = scanTextContent(bodyText, {
      file: ctx.file,
      scanPii: scanOpts.scanPii,
      scanEmails: scanOpts.scanEmails,
      entropyThreshold: scanOpts.entropyThreshold,
      piiSalt: ctx.piiSalt,
      fingerprintKey: ctx.fingerprintKey,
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
        addFinding({
          ...ctx,
          ruleId: 'CK_HAR_AUTH_HEADER',
          line: 1,
          column: 1,
          rawSecret: val,
          detail: (hashLabel, hash12) =>
            `Unredacted HAR ${grp.label} "${name}" credential in entry #${i + 1} (${hashLabel}:${hash12}).`,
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
        addFinding({
          ...ctx,
          ruleId: 'CK_HAR_AUTH_HEADER',
          line: 1,
          column: 1,
          rawSecret: val,
          detail: (hashLabel, hash12) =>
            `Unredacted HAR ${grp.label} session value in entry #${i + 1} (${hashLabel}:${hash12}).`,
        });
      }
    }

    const queryString = entry.request?.queryString;
    if (Array.isArray(queryString)) {
      for (const q of queryString) {
        const qName = String(q?.name ?? '').trim();
        const qVal = String(q?.value ?? '').trim();
        if (!qVal || isSafePlaceholder(qVal)) continue;
        if (HAR_SENSITIVE_PARAM_RE.test(qName) && qVal.length >= 6) {
          addFinding({
            ...ctx,
            ruleId: 'CK_HAR_AUTH_HEADER',
            line: 1,
            column: 1,
            rawSecret: qVal,
            detail: (hashLabel, hash12) =>
              `Unredacted HAR request.queryString "${qName}" credential in entry #${i + 1} (${hashLabel}:${hash12}).`,
          });
        } else if (qVal.length >= 16) {
          scanSubBody(qVal, 'request.queryString', i);
        }
      }
    }

    const postParams = entry.request?.postData?.params;
    if (Array.isArray(postParams)) {
      for (const p of postParams) {
        const pName = String(p?.name ?? '').trim();
        const pVal = String(p?.value ?? '').trim();
        if (!HAR_SENSITIVE_PARAM_RE.test(pName) || pVal.length < 6 || isSafePlaceholder(pVal)) continue;
        addFinding({
          ...ctx,
          ruleId: 'CK_HAR_AUTH_HEADER',
          line: 1,
          column: 1,
          rawSecret: pVal,
          detail: (hashLabel, hash12) =>
            `Unredacted HAR request.postData.params "${pName}" credential in entry #${i + 1} (${hashLabel}:${hash12}).`,
        });
      }
    }

    const postBody = decodeHarBodyText(
      entry.request?.postData?.text,
      entry.request?.postData?.encoding,
      (reason) => ctx.notices && ctx.notices.push(`Skipped HAR entry #${i + 1} postData in "${ctx.file}": ${reason}.`)
    );
    scanSubBody(postBody, 'postData', i);

    const respBody = decodeHarBodyText(
      entry.response?.content?.text,
      entry.response?.content?.encoding,
      (reason) => ctx.notices && ctx.notices.push(`Skipped HAR entry #${i + 1} response.content in "${ctx.file}": ${reason}.`)
    );
    scanSubBody(respBody, 'response.content', i);
  }
}

function buildInvisibleNormalizedView(rawText) {
  const src = toSafeString(rawText);
  if (!HAS_INVISIBLE_FORMAT_RE.test(src)) {
    return {
      text: src,
      changed: false,
      mapSpan: (s, e) => [s, e],
    };
  }
  const parts = [];
  const removed = [];
  let cursor = 0;
  let totalRemoved = 0;
  INVISIBLE_FORMAT_RE.lastIndex = 0;
  let m;
  while ((m = INVISIBLE_FORMAT_RE.exec(src)) !== null) {
    if (m.index > cursor) parts.push(src.slice(cursor, m.index));
    const dPos = m.index - totalRemoved;
    totalRemoved += m[0].length;
    removed.push({ dPos, totalRemoved });
    cursor = m.index + m[0].length;
  }
  if (cursor < src.length) parts.push(src.slice(cursor));
  const mapStart = (pos) => {
    let lo = 0;
    let hi = removed.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (removed[mid].dPos <= pos) lo = mid + 1;
      else hi = mid - 1;
    }
    return hi >= 0 ? pos + removed[hi].totalRemoved : pos;
  };
  const mapEnd = (pos) => (pos > 0 ? mapStart(pos - 1) + 1 : 0);
  return {
    text: parts.join(''),
    changed: true,
    mapSpan: (s, e) => [mapStart(s), Math.max(mapStart(s) + 1, mapEnd(e))],
  };
}

function createChunkOffsetMapper(chunks) {
  const mapOffset = (pos, isEnd) => {
    let lo = 0;
    let hi = chunks.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (chunks[mid].dStart <= pos) lo = mid + 1;
      else hi = mid - 1;
    }
    if (hi < 0) return pos;
    const c = chunks[hi];
    if (pos < c.dEnd) return isEnd ? c.oEnd : c.oStart;
    return c.oEnd + (pos - c.dEnd);
  };
  return {
    mapSpan: (s, e) => {
      const os = mapOffset(s, false);
      const oe = e > s ? mapOffset(e - 1, true) : os;
      return [os, Math.max(os, oe)];
    },
  };
}

function isHexChar(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function buildJsonDecodedView(src) {
  if (!src.includes('\\')) return { text: src, changed: false, mapSpan: (s, e) => [s, e] };
  const parts = [];
  const chunks = [];
  let plainStart = 0;
  let decLen = 0;
  let changed = false;
  const maxLen = src.length;
  for (let i = 0; i < maxLen; i += 1) {
    if (src.charCodeAt(i) !== 92 || i + 1 >= maxLen) continue;
    const nxt = src[i + 1];
    let rep = null;
    let oLen = 2;
    if (nxt === '"') rep = '"';
    else if (nxt === "'") rep = "'";
    else if (nxt === '/') rep = '/';
    else if (nxt === '\\') rep = '\\';
    else if (nxt === 'n') rep = '\n';
    else if (nxt === 'r') rep = '\r';
    else if (nxt === 't') rep = '\t';
    else if (nxt === 'b') rep = '\b';
    else if (nxt === 'f') rep = '\f';
    else if (nxt === 'u' && i + 5 < maxLen) {
      const hex = src.slice(i + 2, i + 6);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        const cp = parseInt(hex, 16);
        oLen = 6;
        if (
          cp >= 0xd800 &&
          cp <= 0xdbff &&
          i + 11 < maxLen &&
          src[i + 6] === '\\' &&
          src[i + 7] === 'u' &&
          /^[0-9a-fA-F]{4}$/.test(src.slice(i + 8, i + 12))
        ) {
          const low = parseInt(src.slice(i + 8, i + 12), 16);
          if (low >= 0xdc00 && low <= 0xdfff) {
            rep = String.fromCharCode(cp, low);
            oLen = 12;
          } else {
            rep = String.fromCharCode(cp);
          }
        } else {
          rep = String.fromCharCode(cp);
        }
      }
    }
    if (rep === null) continue;
    if (i > plainStart) {
      const seg = src.slice(plainStart, i);
      parts.push(seg);
      decLen += seg.length;
    }
    const dStart = decLen;
    parts.push(rep);
    decLen += rep.length;
    chunks.push({ dStart, dEnd: decLen, oStart: i, oEnd: i + oLen });
    changed = true;
    i += oLen - 1;
    plainStart = i + 1;
  }
  if (!changed) return { text: src, changed: false, mapSpan: (s, e) => [s, e] };
  if (plainStart < maxLen) parts.push(src.slice(plainStart));
  return { text: parts.join(''), changed: true, mapSpan: createChunkOffsetMapper(chunks).mapSpan };
}

function buildPercentDecodedView(src) {
  if (!src.includes('%')) return { text: src, changed: false, mapSpan: (s, e) => [s, e] };
  const parts = [];
  const chunks = [];
  let plainStart = 0;
  let decLen = 0;
  let changed = false;
  const maxLen = src.length;
  for (let i = 0; i < maxLen; i += 1) {
    if (src.charCodeAt(i) !== 37 || i + 2 >= maxLen) continue;
    if (!isHexChar(src.charCodeAt(i + 1)) || !isHexChar(src.charCodeAt(i + 2))) continue;
    let runEnd = i;
    while (
      runEnd + 2 < maxLen &&
      src.charCodeAt(runEnd) === 37 &&
      isHexChar(src.charCodeAt(runEnd + 1)) &&
      isHexChar(src.charCodeAt(runEnd + 2))
    ) {
      runEnd += 3;
    }
    const rawRun = src.slice(i, runEnd);
    let rep = null;
    try {
      rep = decodeURIComponent(rawRun);
    } catch {
      const byteLen = (runEnd - i) / 3;
      const bytes = [];
      for (let k = 0; k < byteLen; k += 1) {
        const b = parseInt(src.slice(i + k * 3 + 1, i + k * 3 + 3), 16);
        if (b >= 0x20 && b <= 0x7e) bytes.push(String.fromCharCode(b));
        else {
          bytes.length = 0;
          break;
        }
      }
      if (bytes.length > 0) rep = bytes.join('');
    }
    if (rep === null) {
      i = runEnd - 1;
      continue;
    }
    if (i > plainStart) {
      const seg = src.slice(plainStart, i);
      parts.push(seg);
      decLen += seg.length;
    }
    const dStart = decLen;
    parts.push(rep);
    decLen += rep.length;
    chunks.push({ dStart, dEnd: decLen, oStart: i, oEnd: runEnd });
    changed = true;
    i = runEnd - 1;
    plainStart = runEnd;
  }
  if (!changed) return { text: src, changed: false, mapSpan: (s, e) => [s, e] };
  if (plainStart < maxLen) parts.push(src.slice(plainStart));
  return { text: parts.join(''), changed: true, mapSpan: createChunkOffsetMapper(chunks).mapSpan };
}

function parseUrlUserinfoMatch(uim) {
  const raw = uim[0];
  const authority = uim[1];
  const atIdx = authority.lastIndexOf('@');
  if (atIdx <= 0) return null;
  const userinfo = authority.slice(0, atIdx);
  const colonIdx = userinfo.indexOf(':');
  if (colonIdx < 0) return null;
  const user = userinfo.slice(0, colonIdx);
  const pass = userinfo.slice(colonIdx + 1);
  if (user.length > 128 || pass.length < 4 || pass.length > 256) return null;
  const schemeEnd = raw.indexOf('://');
  if (schemeEnd < 0) return null;
  const valStart = uim.index + schemeEnd + 3 + colonIdx + 1;
  const valEnd = valStart + pass.length;
  return { user, pass, valStart, valEnd };
}

/**
 * Strips trailing prose punctuation and unmatched closing brackets from URL query/SAS values
 * while preserving Base64 '=' padding and balanced bracket pairs.
 */
function trimUrlValueTrailingDelimiters(rawVal) {
  const s = toSafeString(rawVal);
  let end = s.length;
  const countChar = (str, ch, limit) => {
    let n = 0;
    for (let i = 0; i < limit; i += 1) {
      if (str[i] === ch) n += 1;
    }
    return n;
  };
  const pairs = { ')': '(', ']': '[', '}': '{' };
  while (end > 0) {
    const ch = s[end - 1];
    if (ch === '.' || ch === ',' || ch === ';' || ch === '!' || ch === '?') {
      end -= 1;
      continue;
    }
    if (Object.hasOwn(pairs, ch)) {
      const openCh = pairs[ch];
      if (countChar(s, ch, end) > countChar(s, openCh, end)) {
        end -= 1;
        continue;
      }
    }
    break;
  }
  return s.slice(0, end);
}

function scanAzureSasSegments(text, onMatch) {
  if (!/sig=/i.test(text) || !/sv=/i.test(text)) return;
  SAS_SEGMENT_RE.lastIndex = 0;
  let seg;
  while ((seg = SAS_SEGMENT_RE.exec(text)) !== null) {
    const s = seg[0];
    if (!SAS_SV_RE.test(s)) continue;
    const sm = SAS_SIG_RE.exec(s);
    if (!sm) continue;
    const val = trimUrlValueTrailingDelimiters(sm[1]);
    if (!val || isTemplateEnvPlaceholder(val)) continue;
    const valStart = seg.index + sm.index + sm[0].length - sm[1].length;
    const valEnd = valStart + val.length;
    onMatch(val, valStart, valEnd);
  }
}

export function redactPemBlocks(rawValue) {
  const input = toSafeString(rawValue);
  if (!input || (!input.includes(PEM_DASH) && !/putty|proc-type/i.test(input))) return input;
  let out = input;
  if (out.includes(PEM_DASH)) {
    PEM_BEGIN_RE.lastIndex = 0;
    PEM_END_RE.lastIndex = 0;
    let nextEnd = PEM_END_RE.exec(out);
    let cursor = 0;
    const parts = [];
    let matched = false;
    let m;
    while ((m = PEM_BEGIN_RE.exec(out)) !== null) {
      if (m.index < cursor) continue;
      matched = true;
      if (m.index > cursor) parts.push(out.slice(cursor, m.index));
      const beginEnd = m.index + m[0].length;
      while (nextEnd !== null && nextEnd.index < beginEnd) {
        PEM_END_RE.lastIndex = Math.max(PEM_END_RE.lastIndex, beginEnd);
        nextEnd = PEM_END_RE.exec(out);
      }
      const blockEnd = nextEnd !== null ? nextEnd.index + nextEnd[0].length : out.length;
      parts.push('[REDACTED:PRIVATE_KEY]');
      cursor = blockEnd;
      if (nextEnd === null) break;
      PEM_BEGIN_RE.lastIndex = cursor;
    }
    if (matched) {
      if (cursor < out.length) parts.push(out.slice(cursor));
      out = parts.join('');
    }
  }
  for (const auxRe of [PEM_END_RE, PUTTY_KEY_RE, PROC_ENCRYPTED_RE]) {
    auxRe.lastIndex = 0;
    out = out.replace(auxRe, '[REDACTED:PRIVATE_KEY]');
  }
  return out;
}

function applyTokenScrubs(text) {
  let out = redactPemBlocks(text);
  for (const tokRe of [ATLASSIAN_TOK_RE, GITHUB_TOK_RE, AWS_KEY_RE, STRIPE_KEY_RE, SLACK_TOK_RE, JWT_RE]) {
    tokRe.lastIndex = 0;
    out = out.replace(tokRe, '[REDACTED:SECRET]');
  }
  if (/aws_?secret/i.test(out)) {
    AWS_SECRET_ACCESS_KEY_RE.lastIndex = 0;
    out = out.replace(AWS_SECRET_ACCESS_KEY_RE, (full, val) => {
      if (isSafePlaceholder(val)) return full;
      const idx = full.lastIndexOf(val);
      return idx >= 0 ? `${full.slice(0, idx)}[REDACTED:SECRET]${full.slice(idx + val.length)}` : '[REDACTED:SECRET]';
    });
  }
  if (out.includes('B') || out.includes('b')) {
    BEARER_AUTH_RE.lastIndex = 0;
    out = out.replace(BEARER_AUTH_RE, (full, val) => {
      let endIdx = val.length;
      while (endIdx > 0 && val.charCodeAt(endIdx - 1) === 46) endIdx -= 1;
      const clean = val.slice(0, endIdx);
      if (clean.length < 12 || isSafePlaceholder(clean) || !isLikelyBearerAuthToken(clean)) return full;
      const idx = full.lastIndexOf(clean);
      return idx >= 0 ? `${full.slice(0, idx)}[REDACTED:SECRET]${full.slice(idx + clean.length)}` : '[REDACTED:SECRET]';
    });
    if (out.includes('asic')) {
      BASIC_AUTH_RE.lastIndex = 0;
      out = out.replace(BASIC_AUTH_RE, (full, val) => {
        if (isSafePlaceholder(val) || !isLikelyBasicAuthToken(val)) return full;
        const idx = full.lastIndexOf(val);
        return idx >= 0 ? `${full.slice(0, idx)}[REDACTED:SECRET]${full.slice(idx + val.length)}` : '[REDACTED:SECRET]';
      });
    }
  }
  if (out.includes('://') && out.includes('@')) {
    const replacements = [];
    URL_AUTHORITY_RE.lastIndex = 0;
    let uim;
    while ((uim = URL_AUTHORITY_RE.exec(out)) !== null) {
      const parsed = parseUrlUserinfoMatch(uim);
      if (!parsed || isTemplateEnvPlaceholder(parsed.pass)) continue;
      replacements.push([parsed.valStart, parsed.valEnd, '[REDACTED:URL_CREDENTIAL]']);
    }
    for (let i = replacements.length - 1; i >= 0; i -= 1) {
      const [s, e, rep] = replacements[i];
      out = out.slice(0, s) + rep + out.slice(e);
    }
  }
  if (out.includes('=')) {
    const replacements = [];
    if (out.includes('?') || out.includes('&')) {
      URL_QUERY_SECRET_RE.lastIndex = 0;
      let uqm;
      while ((uqm = URL_QUERY_SECRET_RE.exec(out)) !== null) {
        const val = trimUrlValueTrailingDelimiters(uqm[1]);
        if (!val || isTemplateEnvPlaceholder(val)) continue;
        const rel = uqm[0].indexOf(`=${val}`);
        const s = uqm.index + (rel >= 0 ? rel + 1 : uqm[0].lastIndexOf(val));
        replacements.push([s, s + val.length, '[REDACTED:SECRET]']);
      }
    }
    scanAzureSasSegments(out, (_val, s, e) => {
      if (!replacements.some(([rs, re]) => s < re && e > rs)) {
        replacements.push([s, e, '[REDACTED:SECRET]']);
      }
    });
    replacements.sort((a, b) => a[0] - b[0]);
    for (let i = replacements.length - 1; i >= 0; i -= 1) {
      const [s, e, rep] = replacements[i];
      out = out.slice(0, s) + rep + out.slice(e);
    }
  }
  return out;
}

export function scrubSensitiveText(rawValue) {
  const input = stripControlAndSurrogates(rawValue);
  if (!input) return '';
  let out = applyTokenScrubs(input);
  if (HAS_INVISIBLE_FORMAT_RE.test(out)) {
    const norm = buildInvisibleNormalizedView(out);
    const scrubbedNorm = applyTokenScrubs(norm.text);
    if (scrubbedNorm !== norm.text) out = scrubbedNorm;
  }
  if (out.includes('%') || out.includes('\\')) {
    const jsonView = buildJsonDecodedView(out);
    if (jsonView.changed) {
      const jNorm = buildInvisibleNormalizedView(jsonView.text);
      const jScrubbed = applyTokenScrubs(jNorm.text);
      if (jScrubbed !== jNorm.text) out = jScrubbed;
      else if (jNorm.text.includes('%')) {
        const pFromJ = buildPercentDecodedView(jNorm.text);
        if (pFromJ.changed) {
          const pjNorm = buildInvisibleNormalizedView(pFromJ.text);
          const pjScrubbed = applyTokenScrubs(pjNorm.text);
          if (pjScrubbed !== pjNorm.text) out = pjScrubbed;
        }
      }
    }
    if (out.includes('%')) {
      const pctView = buildPercentDecodedView(out);
      if (pctView.changed) {
        const pNorm = buildInvisibleNormalizedView(pctView.text);
        const pScrubbed = applyTokenScrubs(pNorm.text);
        if (pScrubbed !== pNorm.text) out = pScrubbed;
        else if (pNorm.text.includes('%')) {
          const pctView2 = buildPercentDecodedView(pNorm.text);
          if (pctView2.changed) {
            const pNorm2 = buildInvisibleNormalizedView(pctView2.text);
            const pScrubbed2 = applyTokenScrubs(pNorm2.text);
            if (pScrubbed2 !== pNorm2.text) out = pScrubbed2;
          }
        }
      }
    }
  }
  return out;
}

function captureOrigRawSlice(ctx, origStart, origEnd) {
  if (typeof origStart === 'number' && typeof origEnd === 'number' && origEnd > origStart) {
    const len = origEnd - origStart;
    if (len >= 6 && len <= 8192) {
      const rawSlice = ctx.origContent.slice(origStart, origEnd);
      if (rawSlice.length >= 6) ctx.rawSecrets.add(rawSlice);
    }
  }
}

function scanViewPass(viewText, ctx, opts) {
  const { scanPii, scanEmails, entropyThreshold, isDecodedView, passLabel, customRules, fromHarPostBody } = opts;
  const { matchedSpans, mapSpan, origLineStarts } = ctx;

  // 1. Short-circuit linear PEM/PuTTY private key detection (incl. literal \n/\r\n)
  scanPemPrivateKeys(viewText, ctx);

  // 2. High-precision linear provider token rules (with O(1) presence pre-guards)
  const tokenRules = [
    ['CK_AWS_ACCESS_KEY', AWS_KEY_RE, (t) => t.includes('AKIA') || t.includes('ASIA')],
    ['CK_GITHUB_TOKEN', GITHUB_TOK_RE, (t) => t.includes('_')],
    ['CK_ATLASSIAN_TOKEN', ATLASSIAN_TOK_RE, (t) => t.includes('ATATT3x')],
    ['CK_STRIPE_KEY', STRIPE_KEY_RE, (t) => t.includes('_live_') || t.includes('whsec_')],
    ['CK_SLACK_TOKEN', SLACK_TOK_RE, (t) => t.includes('xox')],
    ['CK_JWT_TOKEN', JWT_RE, (t) => t.includes('eyJ')],
  ];
  for (const [ruleId, re, guard] of tokenRules) {
    if (!guard(viewText)) continue;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(viewText)) !== null) {
      const [start, end] = mapSpan(m.index, m.index + m[0].length);
      if (overlapsMatchedSpan(matchedSpans, start, end, ruleId)) continue;
      captureOrigRawSlice(ctx, start, end);
      const loc = offsetToLineCol(origLineStarts, start);
      addFinding({
        ...ctx,
        ruleId,
        line: loc.line,
        column: loc.column,
        start,
        end,
        rawSecret: m[0],
        detail: passLabel ? `${RULE_METADATA[ruleId].short} via ${passLabel} (sha256:${sha256Prefix12(m[0])}).` : undefined,
      });
    }
  }

  // 2b. Inline mixed-case aws_secret_access_key assignment
  if (/aws_?secret/i.test(viewText)) {
    AWS_SECRET_ACCESS_KEY_RE.lastIndex = 0;
    let awm;
    while ((awm = AWS_SECRET_ACCESS_KEY_RE.exec(viewText)) !== null) {
      const val = awm[1];
      if (!val || isSafePlaceholder(val)) continue;
      const rel = awm[0].lastIndexOf(val);
      const [start, end] = mapSpan(awm.index + rel, awm.index + rel + val.length);
      if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
      captureOrigRawSlice(ctx, start, end);
      const loc = offsetToLineCol(origLineStarts, start);
      addFinding({
        ...ctx,
        ruleId: 'CK_KV_SECRET',
        line: loc.line,
        column: loc.column,
        start,
        end,
        rawSecret: val,
        detail: (hashLabel, hash12) =>
          `Hardcoded AWS secret access key detected${passLabel ? ` via ${passLabel}` : ''} (${hashLabel}:${hash12}).`,
      });
    }
  }

  // 2c. Pro custom policy regex rules (statically ReDoS-validated; prioritized ahead of generic KV/entropy rules)
  if (!isDecodedView && !fromHarPostBody && Array.isArray(customRules) && customRules.length > 0) {
    for (const cr of customRules) {
      if (!cr || !(cr.regex instanceof RegExp)) continue;
      cr.regex.lastIndex = 0;
      let crm;
      let guard = 0;
      while ((crm = cr.regex.exec(viewText)) !== null && guard < 500) {
        guard += 1;
        if (!crm[0]) {
          cr.regex.lastIndex += 1;
          continue;
        }
        const [start, end] = mapSpan(crm.index, crm.index + crm[0].length);
        if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
        captureOrigRawSlice(ctx, start, end);
        const loc = offsetToLineCol(origLineStarts, start);
        addFinding({
          ...ctx,
          ruleId: cr.id,
          line: loc.line,
          column: loc.column,
          start,
          end,
          rawSecret: crm[0],
          customMeta: {
            name: cr.id,
            category: 'custom_policy',
            severity: cr.severity || 'high',
            preview: `[REDACTED_${cr.id}]`,
            short: cr.message || `Custom policy rule ${cr.id} matched`,
            help: 'Review custom organization secret policy.',
          },
        });
      }
    }
  }

  // 3. Bearer (case-insensitive unbounded) / Basic (case-sensitive entropy-gated) HTTP Auth
  if (viewText.includes(' ') || viewText.includes('\t')) {
    if (viewText.includes('B') || viewText.includes('b')) {
      BEARER_AUTH_RE.lastIndex = 0;
      let bm;
      while ((bm = BEARER_AUTH_RE.exec(viewText)) !== null) {
        const rawVal = bm[1];
        let endIdx = rawVal.length;
        while (endIdx > 0 && rawVal.charCodeAt(endIdx - 1) === 46) endIdx -= 1;
        const val = rawVal.slice(0, endIdx);
        if (val.length < 12 || isSafePlaceholder(val) || !isLikelyBearerAuthToken(val)) continue;
        const valStartLocal = bm.index + bm[0].length - rawVal.length;
        const [valStart, valEnd] = mapSpan(valStartLocal, valStartLocal + val.length);
        if (overlapsMatchedSpan(matchedSpans, valStart, valEnd)) continue;
        captureOrigRawSlice(ctx, valStart, valEnd);
        const loc = offsetToLineCol(origLineStarts, valStart);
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
    }
    if (viewText.includes('asic')) {
      BASIC_AUTH_RE.lastIndex = 0;
      let am;
      while ((am = BASIC_AUTH_RE.exec(viewText)) !== null) {
        const val = am[1];
        if (isSafePlaceholder(val) || !isLikelyBasicAuthToken(val)) continue;
        const valStartLocal = am.index + am[0].lastIndexOf(val);
        const [valStart, valEnd] = mapSpan(valStartLocal, valStartLocal + val.length);
        if (overlapsMatchedSpan(matchedSpans, valStart, valEnd)) continue;
        captureOrigRawSlice(ctx, valStart, valEnd);
        const loc = offsetToLineCol(origLineStarts, valStart);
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
    }
  }

  // 4. URL inline credentials (lastIndexOf('@')), sensitive query params, & order-independent Azure SAS
  if (viewText.includes('://') && viewText.includes('@')) {
    URL_AUTHORITY_RE.lastIndex = 0;
    let uim;
    while ((uim = URL_AUTHORITY_RE.exec(viewText)) !== null) {
      const parsed = parseUrlUserinfoMatch(uim);
      if (!parsed || isTemplateEnvPlaceholder(parsed.pass)) continue;
      const [valStart, valEnd] = mapSpan(parsed.valStart, parsed.valEnd);
      if (overlapsMatchedSpan(matchedSpans, valStart, valEnd)) continue;
      captureOrigRawSlice(ctx, valStart, valEnd);
      const loc = offsetToLineCol(origLineStarts, valStart);
      addFinding({
        ...ctx,
        ruleId: 'CK_URL_CREDENTIAL',
        line: loc.line,
        column: loc.column,
        start: valStart,
        end: valEnd,
        rawSecret: parsed.pass,
      });
    }
  }
  if (viewText.includes('=') && (viewText.includes('?') || viewText.includes('&'))) {
    URL_QUERY_SECRET_RE.lastIndex = 0;
    let uqm;
    while ((uqm = URL_QUERY_SECRET_RE.exec(viewText)) !== null) {
      const val = trimUrlValueTrailingDelimiters(uqm[1]);
      if (!val || isTemplateEnvPlaceholder(val)) continue;
      const relVal = uqm[0].indexOf(`=${val}`);
      const valStartLocal = uqm.index + (relVal >= 0 ? relVal + 1 : uqm[0].lastIndexOf(val));
      const [valStart, valEnd] = mapSpan(valStartLocal, valStartLocal + val.length);
      if (overlapsMatchedSpan(matchedSpans, valStart, valEnd)) continue;
      captureOrigRawSlice(ctx, valStart, valEnd);
      const loc = offsetToLineCol(origLineStarts, valStart);
      addFinding({
        ...ctx,
        ruleId: 'CK_URL_CREDENTIAL',
        line: loc.line,
        column: loc.column,
        start: valStart,
        end: valEnd,
        rawSecret: val,
      });
    }
  }
  if (viewText.includes('=')) {
    scanAzureSasSegments(viewText, (val, localStart, localEnd) => {
      const [valStart, valEnd] = mapSpan(localStart, localEnd);
      if (overlapsMatchedSpan(matchedSpans, valStart, valEnd)) return;
      captureOrigRawSlice(ctx, valStart, valEnd);
      const loc = offsetToLineCol(origLineStarts, valStart);
      addFinding({
        ...ctx,
        ruleId: 'CK_URL_CREDENTIAL',
        line: loc.line,
        column: loc.column,
        start: valStart,
        end: valEnd,
        rawSecret: val,
      });
    });
  }

  // 5a. Linear inline JSON key-value secrets (handles minified Jira/Confluence/API JSON exports)
  if (viewText.includes('"') && viewText.includes(':')) {
    JSON_INLINE_SECRET_RE.lastIndex = 0;
    let jm;
    while ((jm = JSON_INLINE_SECRET_RE.exec(viewText)) !== null) {
      const keyName = jm[1];
      const val = jm[2];
      const minLen = /pass|pwd/i.test(keyName) ? 6 : 8;
      if (val.length < minLen || isSafePlaceholder(val) || /^https?:\/\//i.test(val)) continue;
      const valRel = jm[0].lastIndexOf(`"${val}"`);
      const localStart = jm.index + (valRel >= 0 ? valRel + 1 : jm[0].lastIndexOf(val));
      const [start, end] = mapSpan(localStart, localStart + val.length);
      if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
      captureOrigRawSlice(ctx, start, end);
      const loc = offsetToLineCol(origLineStarts, start);
      addFinding({
        ...ctx,
        ruleId: 'CK_KV_SECRET',
        line: loc.line,
        column: loc.column,
        start,
        end,
        rawSecret: val,
        detail: (hashLabel, hash12) => `Hardcoded JSON credential assignment detected (${hashLabel}:${hash12}).`,
      });
    }
  }

  // 5b. Line-by-line assigned config secrets (.env / YAML / JSON / INI) & Shannon entropy
  const viewLineStarts = isDecodedView ? buildLineStarts(viewText) : ctx.viewLineStarts;
  const lines = viewText.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i];
    if (lineText.length === 0) continue;
    const isLongLine = lineText.length > 8192;
    const scanLine = isLongLine ? lineText.slice(0, 8192) : lineText;
    const lineStartLocal = viewLineStarts[i];
    const trimmedLine = scanLine.trim();
    if (!trimmedLine || trimmedLine.startsWith('#') || trimmedLine.startsWith('//')) continue;
    if (!scanLine.includes('=') && !scanLine.includes(':')) continue;

    const findAssignedValueCol = (keyName, val) => {
      const keyIdx = scanLine.indexOf(keyName);
      const searchFrom = keyIdx >= 0 ? keyIdx + keyName.length : 0;
      const eq = scanLine.indexOf('=', searchFrom);
      const co = scanLine.indexOf(':', searchFrom);
      const sep = eq === -1 ? co : co === -1 ? eq : Math.min(eq, co);
      const col = sep >= 0 ? scanLine.indexOf(val, sep + 1) : scanLine.lastIndexOf(val);
      return col >= 0 ? col : scanLine.lastIndexOf(val);
    };

    const sensM = KV_SENSITIVE_LINE_RE.exec(scanLine);
    if (sensM) {
      const keyName = sensM[1];
      const rawRhs = sensM[2].trimEnd();
      if (rawRhs) {
        const { value } = stripWrappedValue(rawRhs);
        const minLen = /pass|pwd/i.test(keyName) ? 6 : 8;
        if (value.length >= minLen && !isSafePlaceholder(value) && !/^https?:\/\//i.test(value)) {
          const valCol = findAssignedValueCol(keyName, value);
          const localStart = lineStartLocal + Math.max(0, valCol);
          const [start, end] = mapSpan(localStart, localStart + value.length);
          if (!overlapsMatchedSpan(matchedSpans, start, end)) {
            captureOrigRawSlice(ctx, start, end);
            const loc = offsetToLineCol(origLineStarts, start);
            addFinding({
              ...ctx,
              ruleId: 'CK_KV_SECRET',
              line: loc.line,
              column: loc.column,
              start,
              end,
              rawSecret: value,
              detail: (hashLabel, hash12) => `Hardcoded credential assignment detected (${hashLabel}:${hash12}).`,
            });
            continue;
          }
        }
      }
    }

    if (isLongLine || isDecodedView) continue;

    // High-entropy assigned values with false-positive suppressions
    const anyM = KV_ANY_ASSIGN_RE.exec(scanLine);
    if (anyM) {
      const rawRhs = anyM[2].trimEnd();
      if (rawRhs) {
        const { value } = stripWrappedValue(rawRhs);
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
            const localStart = lineStartLocal + Math.max(0, valCol);
            const [start, end] = mapSpan(localStart, localStart + value.length);
            if (!overlapsMatchedSpan(matchedSpans, start, end)) {
              const loc = offsetToLineCol(origLineStarts, start);
              addFinding({
                ...ctx,
                ruleId: 'CK_HIGH_ENTROPY_SECRET',
                line: loc.line,
                column: loc.column,
                start,
                end,
                rawSecret: value,
                detail: `High-entropy credential assignment detected (${ent.toFixed(2)} bits/char) (sha256:${sha256Prefix12(value)}).`,
              });
            }
          }
        }
      }
    }
  }

  // 7. Optional PII detectors (two-pass Luhn payment cards, SSN, and independent opt-in email)
  if (!isDecodedView) {
    if (scanPii) {
      if (viewText.length >= 13) {
        for (const cardRe of [HYPHEN_OR_PLAIN_CARD_RE, SPACE_CARD_RE]) {
          if (cardRe === SPACE_CARD_RE && !viewText.includes(' ')) continue;
          cardRe.lastIndex = 0;
          let cm;
          while ((cm = cardRe.exec(viewText)) !== null) {
            const [start, end] = mapSpan(cm.index, cm.index + cm[0].length);
            if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
            if (!isLuhnValid(cm[0])) continue;
            const loc = offsetToLineCol(origLineStarts, start);
            addFinding({ ...ctx, ruleId: 'CK_PII_PAYMENT_CARD', line: loc.line, column: loc.column, start, end, rawSecret: cm[0] });
          }
        }
      }

      if (viewText.length >= 11 && viewText.includes('-')) {
        SSN_RE.lastIndex = 0;
        let sm;
        while ((sm = SSN_RE.exec(viewText)) !== null) {
          const [start, end] = mapSpan(sm.index, sm.index + sm[0].length);
          if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
          const loc = offsetToLineCol(origLineStarts, start);
          addFinding({ ...ctx, ruleId: 'CK_PII_SSN', line: loc.line, column: loc.column, start, end, rawSecret: sm[0] });
        }
      }
    }

    if (scanEmails && viewText.includes('@')) {
      EMAIL_RE.lastIndex = 0;
      let em;
      while ((em = EMAIL_RE.exec(viewText)) !== null) {
        const addr = em[1];
        if (SAFE_EMAIL_DOMAIN_RE.test(addr)) continue;
        const [start, end] = mapSpan(em.index, em.index + addr.length);
        if (overlapsMatchedSpan(matchedSpans, start, end)) continue;
        const loc = offsetToLineCol(origLineStarts, start);
        addFinding({ ...ctx, ruleId: 'CK_PII_EMAIL', line: loc.line, column: loc.column, start, end, rawSecret: addr });
      }
    }
  }
}

function resolveHmacKeyOption(primary, fallback) {
  const pick = (candidate) => {
    const val = typeof candidate === 'function' ? candidate() : candidate;
    if (Buffer.isBuffer(val) && val.length > 0) return val;
    if (typeof val === 'string' && val.trim().length > 0) return val;
    return null;
  };
  return pick(primary) || pick(fallback) || DEFAULT_FINGERPRINT_DOMAIN_KEY;
}

/**
 * Scans UTF-8 text content for secrets, PII, custom policy rules, and HAR export credentials with zero raw secret echo.
 */
export function scanTextContent(text, options = {}) {
  const content = toSafeString(text);
  const file = toSafeString(options.file) || '<input>';
  const scanPii = options.scanPii !== false;
  const scanEmails = Boolean(options.scanEmails);
  const entropyThreshold = Number.isFinite(options.entropyThreshold) ? options.entropyThreshold : 4.5;
  const isHarCandidate = Boolean(options.isHar) || file.toLowerCase().endsWith('.har');
  const customRules = Array.isArray(options.customRules) ? options.customRules : [];

  const findings = [];
  const seenKeys = new Set();
  const matchedSpans = [];
  const rawSecrets = new Set();
  const notices = [];
  const getPiiSalt = () => resolveHmacKeyOption(options.piiSalt, options.fingerprintKey);
  const getFingerprintKey = () => resolveHmacKeyOption(options.fingerprintKey, options.piiSalt);
  const origLineStarts = buildLineStarts(content);
  const normView = buildInvisibleNormalizedView(content);
  const normLineStarts = normView.changed ? buildLineStarts(normView.text) : origLineStarts;
  const baseCtx = {
    findings,
    seenKeys,
    matchedSpans,
    rawSecrets,
    notices,
    piiSalt: getPiiSalt,
    fingerprintKey: getFingerprintKey,
    file,
    origContent: content,
    origLineStarts,
    viewLineStarts: normLineStarts,
    mapSpan: normView.mapSpan,
  };

  scanViewPass(normView.text, baseCtx, {
    scanPii,
    scanEmails,
    entropyThreshold,
    isDecodedView: false,
    passLabel: normView.changed ? 'invisible-char normalization' : '',
    customRules,
    fromHarPostBody: Boolean(options._fromHarPostBody),
  });

  // Bounded 2-stage JSON (\uXXXX, \/, \", \n) and percent-encoding (%XX) decoded views
  if (normView.text.includes('\\') || normView.text.includes('%')) {
    const jsonView = buildJsonDecodedView(normView.text);
    if (jsonView.changed) {
      const jsonNorm = buildInvisibleNormalizedView(jsonView.text);
      const mapJsonSpan = (s, e) => {
        const [js, je] = jsonNorm.mapSpan(s, e);
        const [ns, ne] = jsonView.mapSpan(js, je);
        return normView.mapSpan(ns, ne);
      };
      scanViewPass(
        jsonNorm.text,
        { ...baseCtx, mapSpan: mapJsonSpan },
        { scanPii, scanEmails, entropyThreshold, isDecodedView: true, passLabel: 'json-decoding' }
      );
      if (jsonNorm.text.includes('%')) {
        const pctFromJson = buildPercentDecodedView(jsonNorm.text);
        if (pctFromJson.changed) {
          const pctNorm = buildInvisibleNormalizedView(pctFromJson.text);
          scanViewPass(
            pctNorm.text,
            {
              ...baseCtx,
              mapSpan: (s, e) => {
                const [ps, pe] = pctNorm.mapSpan(s, e);
                const [jns, jne] = pctFromJson.mapSpan(ps, pe);
                return mapJsonSpan(jns, jne);
              },
            },
            { scanPii, scanEmails, entropyThreshold, isDecodedView: true, passLabel: 'percent-decoding' }
          );
        }
      }
    }
    if (normView.text.includes('%')) {
      const pctView = buildPercentDecodedView(normView.text);
      if (pctView.changed) {
        const pctNorm = buildInvisibleNormalizedView(pctView.text);
        const mapPctSpan = (s, e) => {
          const [ps, pe] = pctNorm.mapSpan(s, e);
          const [ns, ne] = pctView.mapSpan(ps, pe);
          return normView.mapSpan(ns, ne);
        };
        scanViewPass(
          pctNorm.text,
          { ...baseCtx, mapSpan: mapPctSpan },
          { scanPii, scanEmails, entropyThreshold, isDecodedView: true, passLabel: 'percent-decoding' }
        );
        if (pctNorm.text.includes('%')) {
          const pctView2 = buildPercentDecodedView(pctNorm.text);
          if (pctView2.changed) {
            const pctNorm2 = buildInvisibleNormalizedView(pctView2.text);
            scanViewPass(
              pctNorm2.text,
              {
                ...baseCtx,
                mapSpan: (s, e) => {
                  const [p2s, p2e] = pctNorm2.mapSpan(s, e);
                  const [p1s, p1e] = pctView2.mapSpan(p2s, p2e);
                  return mapPctSpan(p1s, p1e);
                },
              },
              { scanPii, scanEmails, entropyThreshold, isDecodedView: true, passLabel: 'percent-decoding' }
            );
          }
        }
        if (!jsonView.changed && pctNorm.text.includes('\\')) {
          const jsonFromPct = buildJsonDecodedView(pctNorm.text);
          if (jsonFromPct.changed) {
            const jfpNorm = buildInvisibleNormalizedView(jsonFromPct.text);
            scanViewPass(
              jfpNorm.text,
              {
                ...baseCtx,
                mapSpan: (s, e) => {
                  const [js, je] = jfpNorm.mapSpan(s, e);
                  const [ps, pe] = jsonFromPct.mapSpan(js, je);
                  return mapPctSpan(ps, pe);
                },
              },
              { scanPii, scanEmails, entropyThreshold, isDecodedView: true, passLabel: 'json-decoding' }
            );
          }
        }
      }
    }
  }

  // 6. HAR 1.2 structured auth/cookie/postData deep-scan
  if (
    !options._fromHarPostBody &&
    (isHarCandidate || (normView.text.trimStart().startsWith('{') && normView.text.includes('"entries"')))
  ) {
    scanHarExport(normView.text, baseCtx, { scanPii, scanEmails, entropyThreshold });
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
      a.line - b.line ||
      a.column - b.column ||
      (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0) ||
      (a.sha256Prefix < b.sha256Prefix ? -1 : a.sha256Prefix > b.sha256Prefix ? 1 : 0)
  );

  return { findings, rawSecrets, notices };
}
