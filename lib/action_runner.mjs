/**
 * Pure zero-dependency GitHub Action engine for RevClamp CordonKey CI Gate.
 *
 * Security & Zero-Egress Invariants:
 * - Zero shell/bash invocation (100% pure Node.js 20 ESM).
 * - Immediately emits ::add-mask:: for INPUT_LICENSE-KEY, INPUT_LICENSE_KEY, REVCLAVE_LICENSE_KEY,
 *   CORDONKEY_LICENSE_JSON, INPUT_GITHUB-TOKEN, INPUT_GITHUB_TOKEN, GITHUB_TOKEN, and contained
 *   license-file secrets BEFORE processing (JSON-aware masking prevents corrupting generic JSON lines).
 * - Strict zero-echo DLP guarantee: raw detected secrets and env secrets are scrubbed BEFORE
 *   HTML/Markdown escaping and BEFORE final UTF-8 truncation (<= 1 MiB summary, <= 64 KiB PR comment).
 * - Zero outbound network calls by default (post-pr-comment defaults to false).
 * - Strict GITHUB_API_URL SSRF/private-IP/query/redirect blocking + bounded 1..10 page Link pagination.
 * - Strict lstatSync per-segment symlink & dangling-symlink containment + O_NOFOLLOW output writes.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { SEVERITY_RANK, safeJsonParse, stripInvisibleUnicode, validateSafeCustomRegex } from './dlp_engine.mjs';
import {
  HARD_MAX_FILES,
  matchSimpleGlob,
  readBoundedTextFileSync,
  scanDirectory,
  scanSingleFile,
} from './file_scanner.mjs';
import {
  deepSanitizeStrings,
  formatJson,
  formatJunitXml,
  formatSarif,
  formatTerminal,
  scrubSarifText,
} from './ci_formatters.mjs';
import {
  VALID_PLANS,
  loadAndVerifyLicenseFile,
  parseStrictIsoUtcMs,
  verifyOfflineLicense,
} from './license_engine.mjs';

export const ACTION_VERSION = '1.0.4';
export const FREE_EVAL_MAX_FILES = 25;
export const MAX_STEP_SUMMARY_BYTES = 1024 * 1024;
export const MAX_PR_COMMENT_BYTES = 65536;
export const PR_COMMENT_MARKER = '<!-- revclamp-cordonkey-ci-gate -->';
export const MAX_ANNOTATIONS = 10;
export const GITHUB_API_TIMEOUT_MS = 10000;
export const GITHUB_API_MAX_RETRIES = 3;
export const GITHUB_COMMENTS_MAX_PAGES = 10;
export const MAX_GITHUB_RESPONSE_BYTES = 2 * 1024 * 1024;

const PRICING_URL = 'https://cordonkey-cli.revclamp.com/#pricing';
const ALLOWED_MODES = new Set(['auto', 'single', 'scan']);
const SAFE_REPO_RE = /^(?!\.{1,2}\/)[A-Za-z0-9._-]+\/(?!\.{1,2}$)[A-Za-z0-9._-]+$/;
const SAFE_OUTPUT_KEY_RE = /^[a-z0-9_-]+$/;
const SIMPLE_OUTPUT_VAL_RE = /^[A-Za-z0-9_./:+=-]*$/;
const SENSITIVE_JSON_KEY_RE = /(?:token|secret|password|apikey|privatekey)/i;
const ACTIONABLE_NOTICE_RE =
  /oversized|unreadable|symlink|symbolic link|truncated|entries ceiling|limit|binary|max-files|maximum directory depth|expired waiver/i;
const ALLOWED_POLICY_KEYS = new Set([
  'allowlistSha256Prefixes',
  'ignoreRules',
  'ignoreGlobs',
  'disabledRules',
  'waivers',
  'minSeverity',
  'customRules',
]);
const ALLOWED_WAIVER_KEYS = new Set(['sha256Prefix', 'ruleId', 'file', 'owner', 'reason', 'expiresAt']);
const ALLOWED_CUSTOM_RULE_KEYS = new Set(['id', 'pattern', 'severity', 'message']);

export function escapeWorkflowData(input) {
  return String(input ?? '')
    .replace(/[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeWorkflowProperty(input) {
  return escapeWorkflowData(input)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeHtmlMarkdown(input) {
  const s = String(input ?? '');
  let cleaned = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d || code === 0x2028 || code === 0x2029) {
      cleaned += ' ';
      continue;
    }
    if (
      (code >= 0x00 && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x200e ||
      code === 0x200f ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          cleaned += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    cleaned += s[i];
  }
  return cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\|/g, '&#124;')
    .replace(/`/g, '&#96;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/\(/g, '&#40;')
    .replace(/\)/g, '&#41;');
}

export function truncateUtf8Bytes(text, maxBytes, noticeSuffix) {
  const raw = String(text ?? '');
  if (Buffer.byteLength(raw, 'utf8') <= maxBytes && raw.length <= maxBytes) {
    return raw;
  }
  const suffix = String(noticeSuffix || '\n\n_[Truncated to size limit]_\n');
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const budget = Math.max(0, maxBytes - suffixBytes);
  if (budget === 0) {
    return suffix.slice(0, maxBytes);
  }
  let usedBytes = 0;
  let endIdx = 0;
  for (let i = 0; i < raw.length; ) {
    const cp = raw.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    const chBytes = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (usedBytes + chBytes > budget || endIdx + step + suffix.length > maxBytes) {
      break;
    }
    usedBytes += chBytes;
    endIdx += step;
    i += step;
  }
  return raw.slice(0, endIdx) + suffix;
}

function getActionInput(env, name, defaultValue = '') {
  const ghKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const altKey = `INPUT_${name.replace(/[ -]/g, '_').toUpperCase()}`;
  const val = env[ghKey] !== undefined ? env[ghKey] : env[altKey];
  if (val === undefined || val === null) return defaultValue;
  const trimmed = String(val).trim();
  return trimmed === '' ? defaultValue : trimmed;
}

function parseBoolInput(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const low = String(val).trim().toLowerCase();
  if (low === 'true' || low === '1' || low === 'yes') return true;
  if (low === 'false' || low === '0' || low === 'no') return false;
  return null;
}

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

function tryRealPath(p) {
  if (!p) return null;
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

function collectAllowedRoots(cwd, env, includeTempRoots = true) {
  const roots = [];
  const addRoot = (candidate) => {
    const real = tryRealPath(candidate);
    if (real && !roots.includes(real)) {
      roots.push(real);
    }
  };
  if (env.GITHUB_WORKSPACE) {
    addRoot(env.GITHUB_WORKSPACE);
  } else {
    addRoot(cwd);
  }
  if (includeTempRoots) {
    if (env.RUNNER_TEMP) {
      addRoot(env.RUNNER_TEMP);
    } else if (!env.GITHUB_WORKSPACE) {
      addRoot(os.tmpdir());
    }
  }
  return roots;
}

function deriveSafeRelativeArtifactPath(targetReal, cwd, env) {
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  if (isWithinRealDir(realCwd, targetReal)) {
    const rel = path.relative(realCwd, targetReal).split(path.sep).join('/');
    if (rel && rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel)) {
      return rel;
    }
  }
  const allowedRoots = collectAllowedRoots(cwd, env, true);
  for (const root of allowedRoots) {
    if (isWithinRealDir(root, targetReal)) {
      const rel = path.relative(root, targetReal).split(path.sep).join('/');
      if (rel && rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel)) {
        return rel;
      }
    }
  }
  return path.basename(targetReal);
}

function walkSegmentsContainment(realBase, canonicalTarget, rawPath, { forbidSymlinks }) {
  const relFromBase = path.relative(realBase, canonicalTarget);
  if (relFromBase === '..' || relFromBase.startsWith('..' + path.sep) || path.isAbsolute(relFromBase)) {
    return { ok: false, error: `Path "${rawPath}" escapes allowed root directory.` };
  }
  const segments = relFromBase ? relFromBase.split(path.sep).filter(Boolean) : [];
  let cur = realBase;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        break;
      }
      return { ok: false, error: `Cannot inspect path "${rawPath}": ${err?.code || 'stat error'}` };
    }
    if (lst.isSymbolicLink()) {
      if (forbidSymlinks) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      let realLinkTarget;
      try {
        realLinkTarget = fs.realpathSync(cur);
      } catch {
        return { ok: false, error: `Refusing dangling symbolic link "${rawPath}".` };
      }
      if (!isWithinRealDir(realBase, realLinkTarget)) {
        return { ok: false, error: `Symbolic link "${rawPath}" resolves outside allowed root directory.` };
      }
    }
  }
  return { ok: true, resolved: canonicalTarget };
}

export function resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots = true } = {}) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    const segCheck = walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: false });
    if (!segCheck.ok) return segCheck;
    let realTarget;
    try {
      realTarget = fs.realpathSync(canonicalTarget);
    } catch (err) {
      return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || 'access error'}` };
    }
    if (!isWithinRealDir(baseRoot, realTarget)) {
      return { ok: false, error: `Path "${rawPath}" resolves outside allowed root directory.` };
    }
    return { ok: true, resolved: realTarget };
  }

  const allowedRoots = collectAllowedRoots(cwd, env, allowTempRoots);
  let realTarget;
  try {
    realTarget = fs.realpathSync(rawPath);
  } catch (err) {
    return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || err?.message}` };
  }
  if (!allowedRoots.some((root) => isWithinRealDir(root, realTarget))) {
    return { ok: false, error: `Absolute path "${rawPath}" is outside allowed workspace/temp roots.` };
  }
  return { ok: true, resolved: realTarget };
}

export function resolveSafeWritePath(rawPath, cwd, env) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Output path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    if (canonicalTarget === baseRoot) {
      return { ok: false, error: `Output path "${rawPath}" cannot overwrite workspace root.` };
    }
    return walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
  }

  const allowedRoots = collectAllowedRoots(cwd, env, true);
  const absTarget = path.resolve(rawPath);
  let anc = absTarget;
  let realAnc = null;
  for (let depth = 0; depth < 64; depth += 1) {
    try {
      const lst = fs.lstatSync(anc);
      if (anc === absTarget && lst.isSymbolicLink()) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      realAnc = fs.realpathSync(anc);
      break;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const parent = path.dirname(anc);
        if (parent === anc) break;
        anc = parent;
        continue;
      }
      return { ok: false, error: `Cannot inspect output path "${rawPath}": ${err?.code || 'stat error'}` };
    }
  }
  if (!realAnc) {
    return { ok: false, error: `Cannot resolve ancestor for output path "${rawPath}".` };
  }
  const suffix = path.relative(anc, absTarget);
  const canonicalTarget = suffix ? path.join(realAnc, suffix) : realAnc;
  const matchingRoot = allowedRoots.find((root) => isWithinRealDir(root, realAnc));
  if (!matchingRoot) {
    return { ok: false, error: `Absolute output path "${rawPath}" is outside GITHUB_WORKSPACE and RUNNER_TEMP.` };
  }
  if (canonicalTarget === matchingRoot) {
    return { ok: false, error: `Output path "${rawPath}" cannot overwrite root directory.` };
  }
  return walkSegmentsContainment(matchingRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
}

function writeSafeOutputFile(filePath, content, scrub) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_TRUNC |
    (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags, 0o600);
  try {
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error('Target must be a regular file');
    }
    fs.writeFileSync(fd, scrub(content), 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function buildSecretGuards(env, cwd) {
  const maskLines = [];
  const maskSeen = new Set();
  const scrubTokens = new Set();

  const emitMask = (token) => {
    if (typeof token !== 'string' || token.length < 4 || /[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(token)) return;
    if (!maskSeen.has(token)) {
      maskSeen.add(token);
      maskLines.push(`::add-mask::${token}`);
    }
  };

  const registerSecret = (raw) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    scrubTokens.add(raw);
    scrubTokens.add(trimmed);

    let parsedObj = null;
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const candidate = safeJsonParse(trimmed);
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
          parsedObj = candidate;
        }
      } catch {
        parsedObj = null;
      }
    }

    if (parsedObj) {
      const compact = JSON.stringify(parsedObj);
      scrubTokens.add(compact);
      emitMask(compact);
      if (!raw.includes('\n') && !raw.includes('\r')) {
        emitMask(trimmed);
      }
      if (typeof parsedObj.signature === 'string' && parsedObj.signature.length >= 4) {
        scrubTokens.add(parsedObj.signature);
        emitMask(parsedObj.signature);
      }
      if (typeof parsedObj.licenseId === 'string' && parsedObj.licenseId.length >= 4) {
        scrubTokens.add(parsedObj.licenseId);
        emitMask(parsedObj.licenseId);
      }
      for (const [k, v] of Object.entries(parsedObj)) {
        if (SENSITIVE_JSON_KEY_RE.test(k) && typeof v === 'string' && v.length >= 4) {
          scrubTokens.add(v);
          emitMask(v);
        }
      }
      return;
    }

    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const t = line.trim();
      if (!t) continue;
      emitMask(t);
      if (t.length >= 8) {
        scrubTokens.add(t);
      }
    }
    if (!raw.includes('\n') && !raw.includes('\r')) {
      emitMask(trimmed);
    }
  };

  registerSecret(env['INPUT_LICENSE-KEY']);
  registerSecret(env.INPUT_LICENSE_KEY);
  registerSecret(env.REVCLAVE_LICENSE_KEY);
  registerSecret(env.CORDONKEY_LICENSE_JSON);
  registerSecret(env['INPUT_GITHUB-TOKEN']);
  registerSecret(env.INPUT_GITHUB_TOKEN);
  registerSecret(env.GITHUB_TOKEN);
  registerSecret(env.CORDONKEY_FINGERPRINT_KEY);
  registerSecret(env.CORDONKEY_FINGERPRINT_SALT);

  const licFileRaw = getActionInput(env, 'license-file', '') || String(env.CORDONKEY_LICENSE_PATH || '').trim();
  if (licFileRaw) {
    const safeLic = resolveContainedReadPath(licFileRaw, cwd, env, { allowTempRoots: true });
    if (safeLic.ok) {
      const licRead = readBoundedTextFileSync(safeLic.resolved, 65536);
      if (licRead.ok && !licRead.empty && !licRead.binary) {
        registerSecret(licRead.text);
      }
    }
  }

  let orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);

  const addTransientScrubTokens = (tokenSet) => {
    let changed = false;
    for (const t of tokenSet) {
      if (typeof t === 'string' && t.length >= 6 && !scrubTokens.has(t)) {
        scrubTokens.add(t);
        changed = true;
      }
    }
    if (changed) {
      orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);
    }
  };

  const scrub = (text) => {
    let out = String(text ?? '');
    for (const token of orderedScrub) {
      if (out.includes(token)) {
        out = out.split(token).join('[REDACTED]');
      }
    }
    return out;
  };

  const scrubJsonSerialized = (jsonText) => {
    let out = String(jsonText ?? '');
    for (const token of orderedScrub) {
      const escaped = JSON.stringify(token).slice(1, -1);
      if (escaped.length >= 4 && out.includes(escaped)) {
        out = out.split(escaped).join('[REDACTED]');
      }
    }
    return out;
  };

  const escapeXmlLiteral = (raw) =>
    String(raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;');

  const scrubXmlSerialized = (xmlText) => {
    let out = String(xmlText ?? '');
    for (const token of orderedScrub) {
      const escaped = escapeXmlLiteral(token);
      if (escaped.length >= 4 && out.includes(escaped)) {
        out = out.split(escaped).join('[REDACTED]');
      }
    }
    return out;
  };

  return { maskLines, scrub, scrubJsonSerialized, scrubXmlSerialized, addTransientScrubTokens };
}

export function formatGithubOutputs(outputMap, scrub = (s) => String(s)) {
  const lines = [];
  for (const [key, rawVal] of Object.entries(outputMap)) {
    if (!SAFE_OUTPUT_KEY_RE.test(key)) {
      throw new Error(`Invalid GITHUB_OUTPUT key: ${key}`);
    }
    const val = scrub(String(rawVal ?? ''));
    if (SIMPLE_OUTPUT_VAL_RE.test(val) && !val.includes('\n') && !val.includes('\r')) {
      lines.push(`${key}=${val}`);
    } else {
      let delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      while (val.includes(delim)) {
        delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      }
      lines.push(`${key}<<${delim}`);
      lines.push(val);
      lines.push(delim);
    }
  }
  return lines.join('\n') + '\n';
}

export function buildSafeMarkdownReport(report, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_STEP_SUMMARY_BYTES;
  const includeMarker = Boolean(options.includeMarker);
  const scrub = typeof options.scrub === 'function' ? options.scrub : (s) => scrubSarifText(String(s ?? ''));
  const safeCell = (val) => escapeHtmlMarkdown(scrub(val));
  const tierLabel = safeCell(options.tier || 'free');
  const lines = [];

  if (includeMarker) {
    lines.push(PR_COMMENT_MARKER);
  }
  lines.push(`## RevClamp CordonKey CI Gate: ${report.passed ? 'PASS' : 'FAIL'}`);
  lines.push('');
  lines.push(`- **Policy:** \`fail-severity >= ${safeCell(report.failSeverity)}\` | **PII Scan:** \`${report.scanPii}\` | **Entropy:** \`>= ${report.entropyThreshold}\``);
  lines.push(`- **Tier:** \`${tierLabel}\` | **Scanned:** ${report.scannedFiles} file(s) | **Zero-Echo Mode:** Enabled`);
  lines.push(`- **Findings:** ${report.findings.length} total (${report.blockingFindings.length} blocking, ${report.waivedCount} waived)`);

  if (report.findings.length > 0) {
    lines.push('');
    lines.push('| Severity | Rule | Location | Preview | Fingerprint | Summary |');
    lines.push('|---|---|---|---|---|---|');
    for (const f of report.findings) {
      lines.push(
        `| **${safeCell(f.severity.toUpperCase())}** | <code>${safeCell(f.ruleId)}</code> | <code>${safeCell(f.file)}:${f.line}:${f.column}</code> | <code>${safeCell(f.redactedPreview)}</code> | <code>${safeCell(f.sha256Prefix)}</code> | ${safeCell(f.message)} |`
      );
    }
  } else {
    lines.push('');
    lines.push('No unredacted secrets or PII findings detected.');
  }

  if (report.notices && report.notices.length > 0) {
    lines.push('');
    lines.push('### Notices');
    for (const n of report.notices) {
      lines.push(`- ${safeCell(n)}`);
    }
  }

  lines.push('');
  const scrubbedMd = scrub(lines.join('\n'));
  return truncateUtf8Bytes(
    scrubbedMd,
    maxBytes,
    `\n\n_[CordonKey report truncated to ${maxBytes} bytes limit]_\n`
  );
}

function parseIpv6ToHextets(rawIp) {
  let addr = String(rawIp || '').trim().toLowerCase();
  if (!addr || addr.includes('%')) return null;

  const lastColon = addr.lastIndexOf(':');
  if (addr.includes('.') && lastColon !== -1) {
    const ipv4Tail = addr.slice(lastColon + 1);
    if (net.isIP(ipv4Tail) !== 4) return null;
    const octets = ipv4Tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = (octets[0] << 8) | octets[1];
    const lo = (octets[2] << 8) | octets[3];
    addr = `${addr.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`;
  }

  const dblIdx = addr.indexOf('::');
  if (dblIdx !== -1 && addr.indexOf('::', dblIdx + 2) !== -1) return null;

  let groups;
  if (dblIdx !== -1) {
    const leftRaw = addr.slice(0, dblIdx);
    const rightRaw = addr.slice(dblIdx + 2);
    const left = leftRaw ? leftRaw.split(':') : [];
    const right = rightRaw ? rightRaw.split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
    if (groups.length !== 8) return null;
  }

  const out = new Uint16Array(8);
  for (let i = 0; i < 8; i += 1) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out[i] = parseInt(groups[i], 16);
  }
  return out;
}

function isForbiddenApiHost(hostname) {
  const h = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  const ipVer = net.isIP(h);
  if (ipVer === 4) {
    const parts = h.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ipVer === 6 || h.includes(':')) {
    const hextets = parseIpv6ToHextets(h);
    if (!hextets) return true;
    if ((hextets[0] & 0xe000) !== 0x2000) return true;
    if (hextets[0] === 0x2002) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0000) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0002 && hextets[2] === 0x0000) return true;
    if (hextets[0] === 0x3fff && (hextets[1] & 0xf000) === 0x0000) return true;
    return false;
  }
  return false;
}

export function validateGithubApiUrl(rawUrl) {
  const rawStr = String(rawUrl || 'https://api.github.com').trim();
  if (/(?:^|[\\/])(?:\.\.|%2e%2e|%2e\.|\.%2e)(?:$|[\\/?#])/i.test(rawStr) || /%2e%2e/i.test(rawStr)) {
    return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
  }
  let u;
  try {
    u = new URL(rawStr);
  } catch {
    return { ok: false, reason: 'Invalid GITHUB_API_URL format' };
  }
  if (u.protocol !== 'https:') {
    return { ok: false, reason: 'GITHUB_API_URL must use https://' };
  }
  if (u.username || u.password) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain credentials' };
  }
  if (u.search || u.hash) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain query parameters or fragments' };
  }
  for (const seg of u.pathname.split('/')) {
    let dec = seg;
    try {
      dec = decodeURIComponent(seg);
    } catch {
      return { ok: false, reason: 'GITHUB_API_URL contains invalid percent-encoding' };
    }
    if (seg === '..' || dec === '..' || dec.includes('/')) {
      return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
    }
  }
  if (isForbiddenApiHost(u.hostname)) {
    return { ok: false, reason: 'GITHUB_API_URL targets a forbidden loopback, private, or link-local host' };
  }
  const basePath = u.pathname.replace(/\/+$/, '');
  return {
    ok: true,
    origin: u.origin,
    basePath,
    base: `${u.origin}${basePath}`,
  };
}

function parseNextLinkUrl(linkHeader, expectedOrigin, expectedPathname) {
  if (!linkHeader || typeof linkHeader !== 'string') return null;
  for (const part of linkHeader.split(',')) {
    const m = part.match(/<([^>]+)>\s*;\s*rel=["']?next["']?/i);
    if (!m) continue;
    let nextUrl;
    try {
      nextUrl = new URL(m[1].trim());
    } catch {
      return null;
    }
    if (
      nextUrl.protocol === 'https:' &&
      nextUrl.origin === expectedOrigin &&
      nextUrl.pathname === expectedPathname &&
      !nextUrl.username &&
      !nextUrl.password
    ) {
      return nextUrl.toString();
    }
    return null;
  }
  return null;
}

function resolvePullRequestNumber(env) {
  if (env.GITHUB_EVENT_PATH) {
    const evRead = readBoundedTextFileSync(env.GITHUB_EVENT_PATH, 5 * 1024 * 1024);
    if (evRead.ok && !evRead.empty && !evRead.binary) {
      try {
        const ev = safeJsonParse(evRead.text);
        const num = Number(ev?.pull_request?.number ?? ev?.issue?.number ?? ev?.number);
        if (Number.isInteger(num) && num > 0) return num;
      } catch {
        // fallback to GITHUB_REF
      }
    }
  }
  const refMatch = String(env.GITHUB_REF || '').match(/^refs\/pull\/(\d+)\//);
  return refMatch ? Number(refMatch[1]) : null;
}

async function cancelResponseBody(resp) {
  if (typeof resp?.body?.cancel === 'function') {
    try {
      await resp.body.cancel();
    } catch (cancelErr) {
      void cancelErr;
    }
  }
}

async function readBoundedJsonResponse(resp, maxBytes = MAX_GITHUB_RESPONSE_BYTES) {
  const clHeader = resp?.headers?.get?.('content-length');
  if (clHeader !== null && clHeader !== undefined && String(clHeader).trim() !== '') {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      await cancelResponseBody(resp);
      return { ok: false, reason: `GitHub API comment list response exceeds ${maxBytes} bytes limit` };
    }
  }

  if (typeof resp?.body?.getReader === 'function') {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = value instanceof Uint8Array ? value : Buffer.from(value);
        total += buf.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch (cancelErr) {
            void cancelErr;
          }
          return { ok: false, reason: `GitHub API comment list response exceeds ${maxBytes} bytes limit` };
        }
        chunks.push(buf);
      }
      const rawText = Buffer.concat(chunks, total).toString('utf8');
      return { ok: true, data: safeJsonParse(rawText) };
    } catch {
      try {
        await reader.cancel();
      } catch (cancelErr) {
        void cancelErr;
      }
      return { ok: false, reason: 'GitHub API returned non-JSON comment list response' };
    }
  }

  if (typeof resp?.text === 'function') {
    try {
      const rawText = await resp.text();
      if (Buffer.byteLength(rawText, 'utf8') > maxBytes) {
        return { ok: false, reason: `GitHub API comment list response exceeds ${maxBytes} bytes limit` };
      }
      return { ok: true, data: safeJsonParse(rawText) };
    } catch {
      return { ok: false, reason: 'GitHub API returned non-JSON comment list response' };
    }
  }

  try {
    return { ok: true, data: await resp.json() };
  } catch {
    return { ok: false, reason: 'GitHub API returned non-JSON comment list response' };
  }
}

async function boundedGithubFetch(fetchImpl, url, init) {
  let lastErr = 'GitHub API request failed';
  for (let attempt = 1; attempt <= GITHUB_API_MAX_RETRIES; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), GITHUB_API_TIMEOUT_MS);
    try {
      const resp = await fetchImpl(url, { ...init, redirect: 'error', signal: controller.signal });
      if (resp.status >= 200 && resp.status < 300) {
        return { ok: true, response: resp };
      }
      if (resp.status >= 400 && resp.status < 500 && resp.status !== 429) {
        if (typeof resp.body?.cancel === 'function') {
          try {
            await resp.body.cancel();
          } catch (cancelErr) {
            void cancelErr;
          }
        }
        return { ok: false, status: resp.status, error: `GitHub API returned HTTP ${resp.status}` };
      }
      if (typeof resp.body?.cancel === 'function') {
        try {
          await resp.body.cancel();
        } catch (cancelErr) {
          void cancelErr;
        }
      }
      lastErr = `GitHub API transient HTTP ${resp.status}`;
    } catch (err) {
      lastErr =
        err?.name === 'AbortError'
          ? `GitHub API timed out (${GITHUB_API_TIMEOUT_MS}ms)`
          : `GitHub API request failed (${err?.code || 'network error'})`;
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, status: 0, error: lastErr };
}

async function upsertPrComment({ env, token, body, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  const [ownerSeg, repoSeg] = repo.split('/');
  if (
    !SAFE_REPO_RE.test(repo) ||
    ownerSeg === '.' ||
    ownerSeg === '..' ||
    repoSeg === '.' ||
    repoSeg === '..'
  ) {
    return { ok: false, skipped: true, reason: 'Invalid or missing GITHUB_REPOSITORY' };
  }
  const prNumber = resolvePullRequestNumber(env);
  if (!prNumber) {
    return { ok: false, skipped: true, reason: 'No pull request number found in GITHUB_EVENT_PATH or GITHUB_REF' };
  }
  const apiCheck = validateGithubApiUrl(env.GITHUB_API_URL || 'https://api.github.com');
  if (!apiCheck.ok) {
    return { ok: false, skipped: false, reason: apiCheck.reason };
  }

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `revclamp-cordonkey-github-action/${ACTION_VERSION}`,
  };

  const commentsPath = `${apiCheck.basePath}/repos/${repo}/issues/${prNumber}/comments`;
  let nextUrl = `${apiCheck.origin}${commentsPath}?per_page=100`;
  let existing = null;

  for (let page = 1; page <= GITHUB_COMMENTS_MAX_PAGES && nextUrl; page += 1) {
    const listRes = await boundedGithubFetch(fetchImpl, nextUrl, { method: 'GET', headers });
    if (!listRes.ok) {
      return { ok: false, skipped: false, reason: listRes.error };
    }
    const parsedRes = await readBoundedJsonResponse(listRes.response, MAX_GITHUB_RESPONSE_BYTES);
    if (!parsedRes.ok) {
      return { ok: false, skipped: false, reason: parsedRes.reason };
    }
    const comments = parsedRes.data;
    if (Array.isArray(comments)) {
      const found = comments.find(
        (c) =>
          typeof c?.body === 'string' &&
          c.body.includes(PR_COMMENT_MARKER) &&
          Number.isInteger(c?.id) &&
          c.id > 0
      );
      if (found) {
        existing = found;
        break;
      }
    }
    const linkHeader = listRes.response.headers?.get?.('link') || '';
    nextUrl = parseNextLinkUrl(linkHeader, apiCheck.origin, commentsPath);
  }

  const upsertUrl = existing
    ? `${apiCheck.base}/repos/${repo}/issues/comments/${existing.id}`
    : `${apiCheck.origin}${commentsPath}`;
  const upsertMethod = existing ? 'PATCH' : 'POST';

  const writeRes = await boundedGithubFetch(fetchImpl, upsertUrl, {
    method: upsertMethod,
    headers,
    body: JSON.stringify({ body }),
  });
  if (!writeRes.ok) {
    return { ok: false, skipped: false, reason: writeRes.error };
  }
  await cancelResponseBody(writeRes.response);
  return { ok: true, updated: Boolean(existing), prNumber };
}

function normalizePolicyFilePath(rawPath) {
  return stripInvisibleUnicode(rawPath)
    .trim()
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/\/+/g, '/');
}

function validateAndNormalizePolicy(rawObj) {
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    throw new Error('Policy file must be a JSON object');
  }
  const unknownKeys = Object.keys(rawObj).filter((k) => !ALLOWED_POLICY_KEYS.has(k));
  if (unknownKeys.length > 0) {
    throw new Error(
      `Unknown policy field(s): ${unknownKeys.join(', ')}. Supported fields: ${[...ALLOWED_POLICY_KEYS].join(', ')}`
    );
  }

  for (const arrKey of ['allowlistSha256Prefixes', 'ignoreRules', 'ignoreGlobs', 'disabledRules']) {
    if (rawObj[arrKey] !== undefined && !Array.isArray(rawObj[arrKey])) {
      throw new Error(`Policy field "${arrKey}" must be an array of strings`);
    }
    if (Array.isArray(rawObj[arrKey]) && rawObj[arrKey].some((v) => typeof v !== 'string')) {
      throw new Error(`Policy field "${arrKey}" must contain only strings`);
    }
  }

  const allowlistSha256Prefixes = Array.isArray(rawObj.allowlistSha256Prefixes)
    ? rawObj.allowlistSha256Prefixes.map((v) => stripInvisibleUnicode(v).trim().toLowerCase())
    : [];
  if (allowlistSha256Prefixes.some((v) => !/^[a-f0-9]{12}$/.test(v))) {
    throw new Error('Policy field "allowlistSha256Prefixes" entries must be 12-hex SHA-256 prefixes');
  }

  const ignoreRules = [
    ...(Array.isArray(rawObj.ignoreRules) ? rawObj.ignoreRules : []),
    ...(Array.isArray(rawObj.disabledRules) ? rawObj.disabledRules : []),
  ]
    .map((v) => stripInvisibleUnicode(v).trim())
    .filter(Boolean);

  const ignoreGlobs = Array.isArray(rawObj.ignoreGlobs)
    ? rawObj.ignoreGlobs.map((v) => stripInvisibleUnicode(v).trim()).filter(Boolean)
    : [];

  let minSeverity = null;
  if (rawObj.minSeverity !== undefined) {
    if (typeof rawObj.minSeverity !== 'string') {
      throw new Error('Policy field "minSeverity" must be a string (critical, high, medium, or low)');
    }
    const lowSev = stripInvisibleUnicode(rawObj.minSeverity).trim().toLowerCase();
    if (!Object.hasOwn(SEVERITY_RANK, lowSev)) {
      throw new Error(`Policy field "minSeverity" must be one of critical, high, medium, or low`);
    }
    minSeverity = lowSev;
  }

  const waivers = [];
  if (rawObj.waivers !== undefined) {
    if (!Array.isArray(rawObj.waivers)) {
      throw new Error('Policy field "waivers" must be an array of waiver objects');
    }
    for (let i = 0; i < rawObj.waivers.length; i += 1) {
      const w = rawObj.waivers[i];
      if (!w || typeof w !== 'object' || Array.isArray(w)) {
        throw new Error(`Policy field "waivers[${i}]" must be an object`);
      }
      const badWKeys = Object.keys(w).filter((k) => !ALLOWED_WAIVER_KEYS.has(k));
      if (badWKeys.length > 0) {
        throw new Error(`Unknown key(s) in policy waivers[${i}]: ${badWKeys.join(', ')}`);
      }
      if (typeof w.sha256Prefix !== 'string') {
        throw new Error(`Policy waivers[${i}].sha256Prefix must be a 12-hex string`);
      }
      const prefix = stripInvisibleUnicode(w.sha256Prefix).trim().toLowerCase();
      if (!/^[a-f0-9]{12}$/.test(prefix)) {
        throw new Error(`Policy waivers[${i}].sha256Prefix must be a 12-hex SHA-256 prefix`);
      }
      for (const optKey of ['ruleId', 'file', 'owner', 'reason']) {
        if (w[optKey] !== undefined && typeof w[optKey] !== 'string') {
          throw new Error(`Policy waivers[${i}].${optKey} must be a string`);
        }
      }
      let expiresAtMs = null;
      if (w.expiresAt !== undefined) {
        if (typeof w.expiresAt !== 'string') {
          throw new Error(`Policy waivers[${i}].expiresAt must be an ISO-8601 UTC timestamp string`);
        }
        const parsedMs = parseStrictIsoUtcMs(w.expiresAt.trim());
        if (!Number.isFinite(parsedMs)) {
          throw new Error(`Policy waivers[${i}].expiresAt is not a valid ISO-8601 UTC timestamp`);
        }
        expiresAtMs = parsedMs;
      }
      waivers.push({
        sha256Prefix: prefix,
        ruleId: w.ruleId ? stripInvisibleUnicode(w.ruleId).trim() || null : null,
        file: w.file ? normalizePolicyFilePath(w.file) || null : null,
        owner: w.owner ? stripInvisibleUnicode(w.owner).trim() || null : null,
        reason: w.reason ? stripInvisibleUnicode(w.reason).trim() || null : null,
        expiresAtMs,
      });
    }
  }

  const customRules = [];
  if (rawObj.customRules !== undefined) {
    if (!Array.isArray(rawObj.customRules)) {
      throw new Error('Policy field "customRules" must be an array of rule objects');
    }
    if (rawObj.customRules.length > 50) {
      throw new Error('Policy field "customRules" cannot exceed 50 rules');
    }
    for (let i = 0; i < rawObj.customRules.length; i += 1) {
      const cr = rawObj.customRules[i];
      if (!cr || typeof cr !== 'object' || Array.isArray(cr)) {
        throw new Error(`Policy field "customRules[${i}]" must be an object`);
      }
      const badCrKeys = Object.keys(cr).filter((k) => !ALLOWED_CUSTOM_RULE_KEYS.has(k));
      if (badCrKeys.length > 0) {
        throw new Error(`Unknown key(s) in policy customRules[${i}]: ${badCrKeys.join(', ')}`);
      }
      const id = typeof cr.id === 'string' ? stripInvisibleUnicode(cr.id).trim() : '';
      if (!/^[A-Za-z0-9_-]{3,64}$/.test(id)) {
        throw new Error(`Policy customRules[${i}].id must match /^[A-Za-z0-9_-]{3,64}$/`);
      }
      const checked = validateSafeCustomRegex(cr.pattern);
      if (!checked.ok) {
        throw new Error(`Unsafe policy customRules[${i}] ("${id}"): ${checked.reason}`);
      }
      let severity = 'high';
      if (cr.severity !== undefined) {
        if (typeof cr.severity !== 'string') {
          throw new Error(`Policy customRules[${i}].severity must be a string`);
        }
        const lowSev = stripInvisibleUnicode(cr.severity).trim().toLowerCase();
        if (!Object.hasOwn(SEVERITY_RANK, lowSev)) {
          throw new Error(`Policy customRules[${i}].severity must be critical, high, medium, or low`);
        }
        severity = lowSev;
      }
      if (cr.message !== undefined && typeof cr.message !== 'string') {
        throw new Error(`Policy customRules[${i}].message must be a string`);
      }
      customRules.push({
        id,
        regex: checked.regex,
        severity,
        message: cr.message ? stripInvisibleUnicode(cr.message).trim() || `Custom policy match for ${id}` : `Custom policy match for ${id}`,
      });
    }
  }

  return {
    allowlistSha256Prefixes,
    ignoreRules,
    ignoreGlobs,
    waivers,
    minSeverity,
    customRules,
  };
}

function applyProPolicy(findings, policy, nowMs) {
  if (!policy) return { active: findings, waivedCount: 0, expiredWaiverCount: 0 };
  const allowHashes = new Set(policy.allowlistSha256Prefixes || []);
  const ignoreRules = new Set(policy.ignoreRules || []);
  const ignoreGlobs = Array.isArray(policy.ignoreGlobs) ? policy.ignoreGlobs : [];
  const minRank = policy.minSeverity ? SEVERITY_RANK[policy.minSeverity] || 1 : 1;
  const allWaivers = Array.isArray(policy.waivers) ? policy.waivers : [];
  const activeWaivers = [];
  let expiredWaiverCount = 0;
  for (const w of allWaivers) {
    if (w.expiresAtMs !== null && Number.isFinite(nowMs) && w.expiresAtMs <= nowMs) {
      expiredWaiverCount += 1;
      continue;
    }
    activeWaivers.push(w);
  }

  const active = [];
  let waivedCount = 0;
  for (const f of findings) {
    const fHash = String(f.sha256Prefix || '').toLowerCase();
    const fNormFile = normalizePolicyFilePath(f.file);
    const hashMatch = allowHashes.has(fHash);
    const ruleMatch = ignoreRules.has(f.ruleId);
    const globMatch = ignoreGlobs.some((g) => matchSimpleGlob(g, f.file));
    const minSevSuppressed = (SEVERITY_RANK[f.severity] || 0) < minRank;
    const waiverMatch = activeWaivers.some(
      (w) =>
        w.sha256Prefix === fHash &&
        (!w.ruleId || w.ruleId === f.ruleId) &&
        (!w.file || w.file === fNormFile)
    );
    if (hashMatch || ruleMatch || globMatch || minSevSuppressed || waiverMatch) {
      waivedCount += 1;
    } else {
      active.push(f);
    }
  }
  return { active, waivedCount, expiredWaiverCount };
}

/**
 * Executes RevClamp CordonKey CI Gate end-to-end with pure injected I/O.
 */
export async function runCordonKeyAction(io = {}) {
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const nowDate = io.nowDate === undefined ? new Date() : io.nowDate;
  const fetchImpl = io.fetchImpl || globalThis.fetch;

  // Step 0: Mask secrets BEFORE any processing or logging
  const { maskLines, scrub, scrubJsonSerialized, scrubXmlSerialized, addTransientScrubTokens } = buildSecretGuards(env, cwd);
  const scrubAny = (text) => scrub(scrubSarifText(scrub(String(text ?? ''))));
  const logOut = [];
  const logErr = [];
  const pushOut = (line) => logOut.push(scrubAny(line));
  const pushErr = (line) => logErr.push(scrubAny(line));

  const finalize = (exitCode, outputs = {}, extra = {}) => {
    const cleanOutputs = {};
    for (const [k, v] of Object.entries(outputs)) {
      cleanOutputs[k] = scrubAny(String(v ?? ''));
    }
    if (env.GITHUB_OUTPUT) {
      let outFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_OUTPUT), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0);
        outFd = fs.openSync(env.GITHUB_OUTPUT, appendFlags, 0o600);
        if (!fs.fstatSync(outFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(outFd, formatGithubOutputs(cleanOutputs, scrubAny), 'utf8');
      } catch (err) {
        pushErr(`::error::${escapeWorkflowData(`Failed to write GITHUB_OUTPUT: ${err?.code || 'write error'}`)}`);
        exitCode = 2;
      } finally {
        if (outFd !== -1) {
          try {
            fs.closeSync(outFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
    const allStdout = [...maskLines, ...logOut];
    return {
      exitCode,
      stdout: allStdout.length > 0 ? allStdout.join('\n') + '\n' : '',
      stderr: logErr.length > 0 ? logErr.join('\n') + '\n' : '',
      outputs: cleanOutputs,
      ...extra,
    };
  };

  if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
    pushErr('::error::Invalid evaluation clock timestamp (INVALID_CLOCK).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Parse and validate inputs
  const rawPath = getActionInput(env, 'path', '');
  const rawMode = getActionInput(env, 'mode', 'auto').toLowerCase();
  const glob = getActionInput(env, 'glob', '');
  const maxFilesRaw = getActionInput(env, 'max-files', '');
  const maxFilesExplicit = maxFilesRaw !== '';
  const scanPii = parseBoolInput(getActionInput(env, 'scan-pii', 'true'), true);
  const scanEmails = parseBoolInput(getActionInput(env, 'scan-emails', 'false'), false);
  const entropyRaw = getActionInput(env, 'entropy-threshold', '4.5');
  const failSeverity = getActionInput(env, 'fail-severity', 'high').toLowerCase();
  const policyFileRaw = getActionInput(env, 'policy-file', '');
  const sarifOutRaw = getActionInput(env, 'sarif-file', '');
  const junitOutRaw = getActionInput(env, 'junit-file', '');
  const jsonOutRaw = getActionInput(env, 'json-file', '');
  const writeSummary = parseBoolInput(getActionInput(env, 'write-summary', 'true'), true);
  const failOnFinding = parseBoolInput(getActionInput(env, 'fail-on-finding', 'true'), true);
  const postPrComment = parseBoolInput(getActionInput(env, 'post-pr-comment', 'false'), false);
  const githubToken = getActionInput(env, 'github-token', '');

  if (!rawPath) {
    pushErr('::error::Missing required input "path".');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!ALLOWED_MODES.has(rawMode)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid input mode "${rawMode}". Expected auto, single, or scan.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (scanPii === null || scanEmails === null || writeSummary === null || failOnFinding === null || postPrComment === null) {
    pushErr('::error::Invalid boolean input value (expected true or false).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!/^\d+(?:\.\d+)?$/.test(entropyRaw)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid entropy-threshold "${entropyRaw}". Expected number 3.5..6.0.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const entropyThreshold = Number(entropyRaw);
  if (!Number.isFinite(entropyThreshold) || entropyThreshold < 3.5 || entropyThreshold > 6.0) {
    pushErr(`::error::${escapeWorkflowData(`Invalid entropy-threshold "${entropyRaw}". Expected number 3.5..6.0.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!Object.hasOwn(SEVERITY_RANK, failSeverity)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid fail-severity "${failSeverity}". Expected critical, high, medium, or low.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Optional offline Ed25519 .lic verification (Team or Enterprise; zero env pubkey override)
  const licenseInline =
    getActionInput(env, 'license-key', '') ||
    String(env.REVCLAVE_LICENSE_KEY || '').trim() ||
    String(env.CORDONKEY_LICENSE_JSON || '').trim();
  const licenseFile = getActionInput(env, 'license-file', '') || String(env.CORDONKEY_LICENSE_PATH || '').trim();
  const pubKey = io.publicKey || io.publicKeyPem || undefined;

  let proLicense = null;
  if (licenseFile || licenseInline) {
    let check;
    if (licenseFile) {
      const safeLic = resolveContainedReadPath(licenseFile, cwd, env, { allowTempRoots: true });
      if (!safeLic.ok) {
        pushErr(`::error::${escapeWorkflowData(`License file path rejected: ${safeLic.error}`)}`);
        return finalize(2, { passed: 'false', 'exit-code': '2' });
      }
      check = loadAndVerifyLicenseFile(safeLic.resolved, { nowDate, publicKey: pubKey });
    } else {
      check = verifyOfflineLicense(licenseInline, { nowDate, publicKey: pubKey });
    }
    if (!check.valid) {
      pushErr(`::error::${escapeWorkflowData(`Pro license verification failed (${check.status}): ${check.error}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    proLicense = check;
    if (check.warning) {
      pushOut(`::warning::${escapeWorkflowData(check.warning)}`);
    }
  }

  if (maxFilesExplicit && !/^\d+$/.test(maxFilesRaw)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const tierDefaultMaxFiles = proLicense ? VALID_PLANS[proLicense.claims.plan].maxFiles : FREE_EVAL_MAX_FILES;
  const maxFiles = maxFilesExplicit ? Number(maxFilesRaw) : tierDefaultMaxFiles;
  if (!Number.isInteger(maxFiles) || maxFiles < 1 || maxFiles > HARD_MAX_FILES) {
    pushErr(`::error::${escapeWorkflowData(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Load optional Pro org policy/waiver file
  let policyObj = null;
  if (policyFileRaw) {
    if (!proLicense) {
      pushErr('::error::Org allowlist/waiver policy files (policy-file) require a Pro Team/Enterprise offline license.');
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    const safePol = resolveContainedReadPath(policyFileRaw, cwd, env, { allowTempRoots: true });
    if (!safePol.ok) {
      pushErr(`::error::${escapeWorkflowData(`Policy file path rejected: ${safePol.error}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    const polRead = readBoundedTextFileSync(safePol.resolved, 1024 * 1024);
    if (!polRead.ok || polRead.empty || polRead.binary) {
      const reason = !polRead.ok ? polRead.error : 'Policy file must be non-empty valid UTF-8 and <= 1 MiB';
      pushErr(`::error::${escapeWorkflowData(`Failed to load policy-file "${policyFileRaw}": ${reason}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    try {
      const parsedPolicy = safeJsonParse(polRead.text);
      policyObj = validateAndNormalizePolicy(parsedPolicy);
    } catch (err) {
      const safeErr = err instanceof SyntaxError ? 'Invalid JSON syntax.' : scrubAny(err?.message || 'invalid policy');
      pushErr(`::error::${escapeWorkflowData(`Failed to load policy-file "${policyFileRaw}": ${safeErr}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
  }

  // Resolve target path with strict containment
  const safeTarget = resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots: true });
  if (!safeTarget.ok) {
    pushErr(`::error::${escapeWorkflowData(safeTarget.error)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const targetReal = safeTarget.resolved;
  let targetStat;
  try {
    targetStat = fs.statSync(targetReal);
  } catch (err) {
    pushErr(`::error::${escapeWorkflowData(`Cannot access path "${rawPath}": ${err?.code || 'stat error'}`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  const isSingleFile = targetStat.isFile();
  let resolvedMode = rawMode;
  if (resolvedMode === 'auto') {
    resolvedMode = isSingleFile ? 'single' : 'scan';
  }
  const activeTier = proLicense ? proLicense.claims.plan : isSingleFile ? 'free' : 'demo-eval';

  if (resolvedMode === 'single' && targetStat.isDirectory()) {
    pushErr(`::error::${escapeWorkflowData(`Path "${rawPath}" is a directory, not a single file. Use mode "scan" or "auto".`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  if (!isSingleFile && maxFilesExplicit && maxFiles > tierDefaultMaxFiles) {
    const capMsg = proLicense
      ? `Pro ${proLicense.claims.plan} tier is capped at <= ${tierDefaultMaxFiles} files (max-files ${maxFiles} rejected). Upgrade to Enterprise at ${PRICING_URL} for up to 5,000 files.`
      : `Free evaluation scan mode is capped at <= ${FREE_EVAL_MAX_FILES} files (max-files ${maxFiles} rejected). Supply REVCLAVE_LICENSE_KEY or license-file for Pro fleets up to 5,000 files (${PRICING_URL}).`;
    pushErr(`::error::${escapeWorkflowData(capMsg)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  // Execute DLP scan
  const envFpKey = String(env.CORDONKEY_FINGERPRINT_KEY || '').trim();
  const envFpSalt = String(env.CORDONKEY_FINGERPRINT_SALT || '').trim();
  const fingerprintKey = io.fingerprintKey || envFpKey || envFpSalt || undefined;
  const piiSalt = io.piiSalt || envFpSalt || envFpKey || undefined;

  let scan;
  if (isSingleFile) {
    const relPath = deriveSafeRelativeArtifactPath(targetReal, cwd, env);
    const single = scanSingleFile(targetReal, relPath, targetStat.size, {
      scanPii,
      scanEmails,
      entropyThreshold,
      fingerprintKey,
      piiSalt,
      customRules: policyObj?.customRules,
    });
    if (!single.ok) {
      pushErr(`::error::${escapeWorkflowData(single.error)}`);
      return finalize(single.exitCode || 2, { passed: 'false', 'exit-code': String(single.exitCode || 2), mode: resolvedMode, tier: activeTier });
    }
    scan = {
      ok: true,
      scannedFiles: single.skipped ? 0 : 1,
      truncated: false,
      unreadableDirs: [],
      scannedList: single.skipped ? [] : [{ file: relPath, findingCount: single.findings.length }],
      findings: single.findings,
      rawSecrets: single.rawSecrets,
      notices: single.notices || [],
    };
  } else if (targetStat.isDirectory()) {
    const tierCap = tierDefaultMaxFiles;
    const effectiveMaxFiles = Math.min(maxFiles, tierCap);
    scan = scanDirectory(targetReal, {
      glob,
      ignoreGlobs: policyObj?.ignoreGlobs,
      maxFiles: effectiveMaxFiles,
      scanPii,
      scanEmails,
      entropyThreshold,
      fingerprintKey,
      piiSalt,
      customRules: policyObj?.customRules,
    });
    if (!scan.ok) {
      pushErr(`::error::${escapeWorkflowData(scan.error)}`);
      return finalize(scan.exitCode || 2, { passed: 'false', 'exit-code': String(scan.exitCode || 2), mode: resolvedMode, tier: activeTier });
    }
    if (Array.isArray(scan.unreadableDirs) && scan.unreadableDirs.length > 0) {
      for (const n of (scan.notices || []).slice(0, MAX_ANNOTATIONS)) {
        pushOut(`::warning title=CordonKey ScanNotice::${escapeWorkflowData(n)}`);
      }
      pushErr(
        `::error::${escapeWorkflowData(`Refusing incomplete DLP scan: ${scan.unreadableDirs.length} unreadable director${scan.unreadableDirs.length === 1 ? 'y' : 'ies'} (${scan.unreadableDirs.slice(0, 3).join(', ')}).`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (scan.truncatedByDepth) {
      pushErr(
        `::error::${escapeWorkflowData('Directory exceeds maximum safe scan depth (32); refusing incomplete DLP scan.')}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (!proLicense && (scan.truncatedByFiles || scan.scannedFiles > FREE_EVAL_MAX_FILES)) {
      pushErr(
        `::error::${escapeWorkflowData(`Free evaluation mode is capped at <= ${FREE_EVAL_MAX_FILES} files (directory exceeds cap). Upgrade at ${PRICING_URL} for up to 5,000 files.`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (proLicense && scan.truncatedByFiles && !(maxFilesExplicit && maxFiles < tierCap)) {
      pushErr(
        `::error::${escapeWorkflowData(`Pro ${proLicense.claims.plan} scan hit ${effectiveMaxFiles}-file cap (tier limit ${tierCap}); refusing incomplete DLP scan. Narrow path/glob or pass an explicit partial max-files < ${tierCap}.`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  } else {
    pushErr(`::error::${escapeWorkflowData(`Path "${rawPath}" is neither a regular file nor a directory.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  // Register detected repo secrets for active redaction WITHOUT echoing them in ::add-mask::
  addTransientScrubTokens(scan.rawSecrets);

  const { active: findings, waivedCount, expiredWaiverCount } = applyProPolicy(scan.findings, policyObj, nowDate.getTime());
  const notices = [...(scan.notices || [])];
  if (expiredWaiverCount > 0) {
    notices.push(`Ignored ${expiredWaiverCount} expired waiver(s) in policy-file.`);
  }
  const thresholdRank = SEVERITY_RANK[failSeverity];
  const blockingFindings = findings.filter((f) => (SEVERITY_RANK[f.severity] || 0) >= thresholdRank);
  const passed = blockingFindings.length === 0;

  const rawReport = {
    tool: 'cordonkey-github-action',
    evaluatedAt: nowDate.toISOString(),
    failSeverity,
    scanPii,
    scanEmails,
    entropyThreshold,
    scannedFiles: scan.scannedFiles,
    scannedList: scan.scannedList,
    passed,
    waivedCount,
    findings,
    blockingFindings,
    notices,
    licenseBanner: proLicense
      ? `${proLicense.claims.plan.toUpperCase()} (${proLicense.claims.org}, ${proLicense.claims.seats} seats)`
      : activeTier === 'free'
        ? 'Free Core (Single-File Zero-Echo DLP Gate)'
        : `Free Eval (<= ${FREE_EVAL_MAX_FILES} files; optional offline Ed25519 .lic unlocks up to 5,000 files + org waivers)`,
  };

  // Recursively scrub all string leaves BEFORE formatting SARIF, JUnit XML, JSON, Terminal, or Markdown
  const report = deepSanitizeStrings(rawReport, scrubAny);

  pushOut(formatTerminal(report).trimEnd());

  // Emit bounded, escaped zero-echo GitHub Actions annotations (<= 10)
  let emittedAnnotations = 0;
  for (const f of report.findings) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    const isBlocking = (SEVERITY_RANK[f.severity] || 0) >= thresholdRank;
    const cmd = isBlocking ? 'error' : 'warning';
    const fileProp = escapeWorkflowProperty(f.file);
    const titleProp = escapeWorkflowProperty(`CordonKey ${f.ruleId}`);
    const msg = escapeWorkflowData(`${f.redactedPreview} ${f.message}`);
    pushOut(`::${cmd} file=${fileProp},line=${f.line},col=${f.column},title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }
  for (const notice of report.notices || []) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    if (!ACTIONABLE_NOTICE_RE.test(notice)) continue;
    const titleProp = escapeWorkflowProperty('CordonKey ScanNotice');
    const msg = escapeWorkflowData(notice);
    pushOut(`::warning title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }

  // Optional zero-echo artifact exports (wrapped in try/catch + O_NOFOLLOW + format-safe post-scrub)
  const writtenFiles = { sarif: '', junit: '', json: '' };
  if (sarifOutRaw) {
    const p = resolveSafeWritePath(sarifOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatSarif(report, ACTION_VERSION), scrubJsonSerialized);
      writtenFiles.sarif = sarifOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write SARIF file "${sarifOutRaw}": ${err?.code || 'write error'}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }
  if (junitOutRaw) {
    const p = resolveSafeWritePath(junitOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatJunitXml(report), scrubXmlSerialized);
      writtenFiles.junit = junitOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write JUnit file "${junitOutRaw}": ${err?.code || 'write error'}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }
  if (jsonOutRaw) {
    const p = resolveSafeWritePath(jsonOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatJson(report), scrubJsonSerialized);
      writtenFiles.json = jsonOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write JSON file "${jsonOutRaw}": ${err?.code || 'write error'}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }

  // Write HTML-escaped, scrubbed, 1 MiB-capped GITHUB_STEP_SUMMARY
  let summaryMarkdown = '';
  if (writeSummary) {
    summaryMarkdown = buildSafeMarkdownReport(report, {
      maxBytes: MAX_STEP_SUMMARY_BYTES,
      includeMarker: false,
      tier: activeTier,
      scrub: scrubAny,
    });
    if (env.GITHUB_STEP_SUMMARY) {
      let sumFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_STEP_SUMMARY), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0);
        sumFd = fs.openSync(env.GITHUB_STEP_SUMMARY, appendFlags, 0o600);
        if (!fs.fstatSync(sumFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(sumFd, summaryMarkdown, 'utf8');
      } catch (err) {
        pushOut(`::warning::${escapeWorkflowData(`Could not write GITHUB_STEP_SUMMARY: ${err?.code || 'write error'}`)}`);
      } finally {
        if (sumFd !== -1) {
          try {
            fs.closeSync(sumFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
  }

  // Optional PR Comment (default false -> 0 bytes outbound network egress)
  let prCommentBody = null;
  if (postPrComment) {
    if (!githubToken) {
      pushErr('::error::Input "post-pr-comment" is true, but "github-token" was not provided.');
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    prCommentBody = buildSafeMarkdownReport(report, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: activeTier,
      scrub: scrubAny,
    });
    const prRes = await upsertPrComment({ env, token: githubToken, body: prCommentBody, fetchImpl });
    if (!prRes.ok && !prRes.skipped) {
      pushOut(`::warning::${escapeWorkflowData(`PR comment upsert failed: ${prRes.reason}`)}`);
    }
  }

  const finalExitCode = passed ? 0 : failOnFinding ? 1 : 0;
  return finalize(
    finalExitCode,
    {
      passed: passed ? 'true' : 'false',
      'exit-code': String(finalExitCode),
      mode: resolvedMode,
      tier: activeTier,
      'scanned-files': String(report.scannedFiles),
      'finding-count': String(report.findings.length),
      'blocking-count': String(report.blockingFindings.length),
      'waived-count': String(report.waivedCount),
      'sarif-file': writtenFiles.sarif,
      'junit-file': writtenFiles.junit,
      'json-file': writtenFiles.json,
    },
    { summaryMarkdown, prCommentBody, report }
  );
}
