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
import { SEVERITY_RANK, safeJsonParse } from './dlp_engine.mjs';
import {
  DEFAULT_PRO_MAX_FILES,
  HARD_MAX_FILES,
  matchSimpleGlob,
  scanDirectory,
  scanSingleFile,
} from './file_scanner.mjs';
import {
  formatJson,
  formatJunitXml,
  formatSarif,
  formatTerminal,
  scrubSarifText,
} from './ci_formatters.mjs';
import {
  VALID_PLANS,
  loadAndVerifyLicenseFile,
  verifyOfflineLicense,
} from './license_engine.mjs';

export const ACTION_VERSION = '1.0.1';
export const FREE_EVAL_MAX_FILES = 25;
export const MAX_STEP_SUMMARY_BYTES = 1024 * 1024;
export const MAX_PR_COMMENT_BYTES = 65536;
export const PR_COMMENT_MARKER = '<!-- revclamp-cordonkey-ci-gate -->';
export const MAX_ANNOTATIONS = 10;
export const GITHUB_API_TIMEOUT_MS = 10000;
export const GITHUB_API_MAX_RETRIES = 3;
export const GITHUB_COMMENTS_MAX_PAGES = 10;

const ALLOWED_MODES = new Set(['auto', 'single', 'scan']);
const SAFE_REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const SAFE_OUTPUT_KEY_RE = /^[a-z0-9_-]+$/;
const SIMPLE_OUTPUT_VAL_RE = /^[A-Za-z0-9_./:+=-]*$/;
const SENSITIVE_JSON_KEY_RE = /(?:token|secret|password|apikey|privatekey)/i;

export function escapeWorkflowData(input) {
  return String(input ?? '')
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
    if (code === 0x09 || code === 0x0a || code === 0x0d) {
      cleaned += ' ';
      continue;
    }
    if ((code >= 0x00 && code <= 0x1f) || code === 0x7f) {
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
      return { ok: false, error: `Cannot inspect path "${rawPath}": ${err?.code || err?.message}` };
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
      return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || err?.message}` };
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
      return { ok: false, error: `Cannot inspect output path "${rawPath}": ${err?.code || err?.message}` };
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
    if (typeof token !== 'string' || token.length < 4 || /[\r\n]/.test(token)) return;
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

  const licFileRaw = getActionInput(env, 'license-file', '') || String(env.CORDONKEY_LICENSE_PATH || '').trim();
  if (licFileRaw) {
    const safeLic = resolveContainedReadPath(licFileRaw, cwd, env, { allowTempRoots: true });
    if (safeLic.ok) {
      try {
        const st = fs.statSync(safeLic.resolved);
        if (st.isFile() && st.size > 0 && st.size <= 65536) {
          const content = fs.readFileSync(safeLic.resolved, 'utf8');
          registerSecret(content);
        }
      } catch {
        // handled cleanly later during license resolution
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

  return { maskLines, scrub, addTransientScrubTokens };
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
  const scrub = typeof options.scrub === 'function' ? options.scrub : (s) => String(s ?? '');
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
    lines.push('| Severity | Rule | Location | Preview | SHA-256 Prefix | Summary |');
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
  if (ipVer === 6) {
    if (h === '::' || h === '::1' || h === '0:0:0:0:0:0:0:0' || h === '0:0:0:0:0:0:0:1') return true;
    if (h.startsWith('::ffff:') || h.startsWith('0:0:0:0:0:ffff:') || h.startsWith('0:0:0:0:ffff:0:')) return true;
    if (h.startsWith('64:ff9b:')) return true;
    if (h.startsWith('fc') || h.startsWith('fd')) return true;
    if (/^fe[89ab]/i.test(h)) return true;
    if (h.startsWith('ff')) return true;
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
    try {
      const st = fs.statSync(env.GITHUB_EVENT_PATH);
      if (st.isFile() && st.size > 0 && st.size <= 5 * 1024 * 1024) {
        const ev = safeJsonParse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
        const num = Number(ev?.pull_request?.number ?? ev?.issue?.number ?? ev?.number);
        if (Number.isInteger(num) && num > 0) return num;
      }
    } catch {
      // fallback to GITHUB_REF
    }
  }
  const refMatch = String(env.GITHUB_REF || '').match(/^refs\/pull\/(\d+)\//);
  return refMatch ? Number(refMatch[1]) : null;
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
        return { ok: false, status: resp.status, error: `GitHub API returned HTTP ${resp.status}` };
      }
      lastErr = `GitHub API transient HTTP ${resp.status}`;
    } catch (err) {
      lastErr = err?.name === 'AbortError' ? `GitHub API timed out (${GITHUB_API_TIMEOUT_MS}ms)` : String(err?.message || err);
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, status: 0, error: lastErr };
}

async function upsertPrComment({ env, token, body, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  if (!SAFE_REPO_RE.test(repo)) {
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
    let comments;
    try {
      comments = await listRes.response.json();
    } catch {
      return { ok: false, skipped: false, reason: 'GitHub API returned non-JSON comment list response' };
    }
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
  return { ok: true, updated: Boolean(existing), prNumber };
}

function applyProPolicy(findings, policy) {
  if (!policy) return { active: findings, waivedCount: 0 };
  const allowHashes = new Set(
    Array.isArray(policy.allowlistSha256Prefixes)
      ? policy.allowlistSha256Prefixes
          .map((x) => String(x).trim().toLowerCase())
          .filter((x) => /^[a-f0-9]{12}$/.test(x))
      : []
  );
  const ignoreRules = new Set(
    Array.isArray(policy.ignoreRules) ? policy.ignoreRules.map((x) => String(x).trim()).filter(Boolean) : []
  );
  const ignoreGlobs = Array.isArray(policy.ignoreGlobs)
    ? policy.ignoreGlobs.map((x) => String(x).trim()).filter(Boolean)
    : [];

  const active = [];
  let waivedCount = 0;
  for (const f of findings) {
    const hashMatch = allowHashes.has(f.sha256Prefix.toLowerCase());
    const ruleMatch = ignoreRules.has(f.ruleId);
    const globMatch = ignoreGlobs.some((g) => matchSimpleGlob(g, f.file));
    if (hashMatch || ruleMatch || globMatch) {
      waivedCount += 1;
    } else {
      active.push(f);
    }
  }
  return { active, waivedCount };
}

/**
 * Executes RevClamp CordonKey CI Gate end-to-end with pure injected I/O.
 */
export async function runCordonKeyAction(io = {}) {
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const nowDate = io.nowDate instanceof Date ? io.nowDate : new Date();
  const fetchImpl = io.fetchImpl || globalThis.fetch;

  // Step 0: Mask secrets BEFORE any processing or logging
  const { maskLines, scrub, addTransientScrubTokens } = buildSecretGuards(env, cwd);
  const logOut = [];
  const logErr = [];
  const pushOut = (line) => logOut.push(scrub(line));
  const pushErr = (line) => logErr.push(scrub(line));

  const finalize = (exitCode, outputs = {}, extra = {}) => {
    const cleanOutputs = {};
    for (const [k, v] of Object.entries(outputs)) {
      cleanOutputs[k] = scrub(String(v ?? ''));
    }
    if (env.GITHUB_OUTPUT) {
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_OUTPUT), { recursive: true });
        fs.appendFileSync(env.GITHUB_OUTPUT, formatGithubOutputs(cleanOutputs, scrub), 'utf8');
      } catch (err) {
        pushErr(`::error::${escapeWorkflowData(`Failed to write GITHUB_OUTPUT: ${err?.message || err}`)}`);
        exitCode = 2;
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
  const pubKey = io.publicKey || undefined;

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

  const maxFiles = maxFilesExplicit ? Number(maxFilesRaw) : proLicense ? DEFAULT_PRO_MAX_FILES : FREE_EVAL_MAX_FILES;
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
    try {
      const st = fs.statSync(safePol.resolved);
      if (!st.isFile() || st.size === 0 || st.size > 1024 * 1024) {
        throw new Error('Policy file must be non-empty and <= 1 MiB');
      }
      policyObj = safeJsonParse(fs.readFileSync(safePol.resolved, 'utf8'));
      if (!policyObj || typeof policyObj !== 'object' || Array.isArray(policyObj)) {
        throw new Error('Policy file must be a JSON object');
      }
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to load policy-file "${policyFileRaw}": ${err?.message || err}`)}`);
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
    pushErr(`::error::${escapeWorkflowData(`Cannot access path "${rawPath}": ${err?.code || err?.message}`)}`);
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

  if (!proLicense && !isSingleFile && maxFilesExplicit && maxFiles > FREE_EVAL_MAX_FILES) {
    pushErr(
      `::error::${escapeWorkflowData(`Free evaluation scan mode is capped at <= ${FREE_EVAL_MAX_FILES} files (max-files ${maxFiles} rejected). Supply REVCLAVE_LICENSE_KEY or license-file for Pro fleets up to 5,000 files.`)}`
    );
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  // Execute DLP scan
  let scan;
  if (isSingleFile) {
    const realCwd = tryRealPath(cwd) || path.resolve(cwd);
    const relPath = path.relative(realCwd, targetReal).split(path.sep).join('/') || path.basename(targetReal);
    const single = scanSingleFile(targetReal, relPath, targetStat.size, {
      scanPii,
      scanEmails,
      entropyThreshold,
    });
    if (!single.ok) {
      pushErr(`::error::${escapeWorkflowData(single.error)}`);
      return finalize(single.exitCode || 2, { passed: 'false', 'exit-code': String(single.exitCode || 2), mode: resolvedMode, tier: activeTier });
    }
    scan = {
      ok: true,
      scannedFiles: 1,
      truncated: false,
      scannedList: single.skipped ? [] : [{ file: relPath, findingCount: single.findings.length }],
      findings: single.findings,
      rawSecrets: single.rawSecrets,
      notices: single.notices || [],
    };
  } else if (targetStat.isDirectory()) {
    const tierCap = proLicense ? VALID_PLANS[proLicense.claims.plan].maxFiles : FREE_EVAL_MAX_FILES;
    const effectiveMaxFiles = Math.min(maxFiles, tierCap);
    scan = scanDirectory(targetReal, {
      glob,
      maxFiles: effectiveMaxFiles,
      scanPii,
      scanEmails,
      entropyThreshold,
    });
    if (!scan.ok) {
      pushErr(`::error::${escapeWorkflowData(scan.error)}`);
      return finalize(scan.exitCode || 2, { passed: 'false', 'exit-code': String(scan.exitCode || 2), mode: resolvedMode, tier: activeTier });
    }
    if (!proLicense && (scan.truncated || scan.scannedFiles > FREE_EVAL_MAX_FILES)) {
      pushErr(
        `::error::${escapeWorkflowData(`Free evaluation mode is capped at <= ${FREE_EVAL_MAX_FILES} files (directory exceeds cap). Upgrade at https://cordonkey.revclamp.com/ for up to 5,000 files.`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  } else {
    pushErr(`::error::${escapeWorkflowData(`Path "${rawPath}" is neither a regular file nor a directory.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  // Register detected repo secrets for active redaction WITHOUT echoing them in ::add-mask::
  addTransientScrubTokens(scan.rawSecrets);

  const { active: findings, waivedCount } = applyProPolicy(scan.findings, policyObj);
  const thresholdRank = SEVERITY_RANK[failSeverity];
  const blockingFindings = findings.filter((f) => (SEVERITY_RANK[f.severity] || 0) >= thresholdRank);
  const passed = blockingFindings.length === 0;

  const report = {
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
    notices: scan.notices || [],
    licenseBanner: proLicense
      ? `${proLicense.claims.plan.toUpperCase()} (${proLicense.claims.org}, ${proLicense.claims.seats} seats)`
      : activeTier === 'free'
        ? 'Free Core (Single-File Zero-Echo DLP Gate)'
        : `Free Eval (<= ${FREE_EVAL_MAX_FILES} files; optional offline Ed25519 .lic unlocks up to 5,000 files + org waivers)`,
  };

  pushOut(formatTerminal(report).trimEnd());

  // Emit bounded, escaped zero-echo GitHub Actions annotations (<= 10)
  let emittedAnnotations = 0;
  for (const f of findings) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    const isBlocking = (SEVERITY_RANK[f.severity] || 0) >= thresholdRank;
    const cmd = isBlocking ? 'error' : 'warning';
    const fileProp = escapeWorkflowProperty(scrub(f.file));
    const titleProp = escapeWorkflowProperty(`CordonKey ${f.ruleId}`);
    const msg = escapeWorkflowData(scrub(`${f.redactedPreview} ${f.message}`));
    pushOut(`::${cmd} file=${fileProp},line=${f.line},col=${f.column},title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }

  // Optional zero-echo artifact exports (wrapped in try/catch + O_NOFOLLOW)
  const writtenFiles = { sarif: '', junit: '', json: '' };
  if (sarifOutRaw) {
    const p = resolveSafeWritePath(sarifOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatSarif(report, ACTION_VERSION), (t) => scrub(scrubSarifText(t)));
      writtenFiles.sarif = sarifOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write SARIF file "${sarifOutRaw}": ${err?.code || err?.message}`)}`);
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
      writeSafeOutputFile(p.resolved, formatJunitXml(report), scrub);
      writtenFiles.junit = junitOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write JUnit file "${junitOutRaw}": ${err?.code || err?.message}`)}`);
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
      writeSafeOutputFile(p.resolved, formatJson(report), scrub);
      writtenFiles.json = jsonOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write JSON file "${jsonOutRaw}": ${err?.code || err?.message}`)}`);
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
      scrub,
    });
    if (env.GITHUB_STEP_SUMMARY) {
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_STEP_SUMMARY), { recursive: true });
        fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summaryMarkdown, 'utf8');
      } catch (err) {
        pushOut(`::warning::${escapeWorkflowData(`Could not write GITHUB_STEP_SUMMARY: ${err?.message || err}`)}`);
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
      scrub,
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
      'finding-count': String(findings.length),
      'blocking-count': String(blockingFindings.length),
      'waived-count': String(waivedCount),
      'sarif-file': writtenFiles.sarif,
      'junit-file': writtenFiles.junit,
      'json-file': writtenFiles.json,
    },
    { summaryMarkdown, prCommentBody, report }
  );
}
