/**
 * Zero-dependency recursive text/config/HAR/export DLP file scanner for RevClamp CordonKey CI Gate.
 *
 * Security & Boundedness Invariants:
 * - Bounded recursion depth <= 32, max files <= 5000, max file size <= 5 MiB (stat before read).
 * - Strict fs.realpathSync root containment + visited-directory loop guard (never reads escaping symlinks).
 * - Binary NUL-byte sniffing skips non-UTF8 binaries cleanly without error spam.
 */
import fs from 'node:fs';
import path from 'node:path';
import { scanTextContent } from './dlp_engine.mjs';

export const DEFAULT_PRO_MAX_FILES = 5000;
export const HARD_MAX_FILES = 5000;
export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const MAX_DIR_DEPTH = 32;

const SUPPORTED_EXTS = new Set([
  '.env',
  '.json',
  '.har',
  '.yaml',
  '.yml',
  '.xml',
  '.txt',
  '.log',
  '.md',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.sh',
  '.properties',
  '.conf',
  '.ini',
  '.toml',
  '.cfg',
  '.csv',
  '.sql',
  '.tf',
  '.tfvars',
  '.hcl',
  '.pem',
  '.key',
]);

const IGNORED_DIRS = new Set(['.git', 'node_modules', '.hg', '.svn']);

function normalizePosix(relPath) {
  return relPath.split(path.sep).join('/');
}

function isSupportedFilename(fileName) {
  const low = fileName.toLowerCase();
  if (low === '.env' || low.startsWith('.env.')) return true;
  const ext = path.extname(low);
  return SUPPORTED_EXTS.has(ext);
}

/**
 * Linear-time glob matcher supporting *, **, and ? without exponential backtracking.
 */
export function matchSimpleGlob(pattern, candidate) {
  const pat = String(pattern || '').trim();
  if (!pat || pat === '*' || pat === '**/*') return true;
  const parts = pat.split(',').map((s) => s.trim()).filter(Boolean);
  for (const p of parts) {
    if (matchOneGlob(p, candidate)) return true;
  }
  return false;
}

function matchOneGlob(pattern, text) {
  const target = pattern.includes('/') ? text : path.posix.basename(text);
  let pi = 0;
  let ti = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const p = pattern.replace(/\*+/g, '*');

  while (ti < target.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === target[ti])) {
      pi += 1;
      ti += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi += 1;
  return pi === p.length;
}

function isWithinRealRoot(realRoot, realCandidate) {
  if (realCandidate === realRoot) return true;
  const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  return realCandidate.startsWith(prefix);
}

function isLikelyBinary(buf) {
  const limit = Math.min(buf.length, 8192);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function collectCandidateFiles(rootDir, options) {
  const maxFiles = Math.min(Math.max(Number(options.maxFiles ?? DEFAULT_PRO_MAX_FILES), 1), HARD_MAX_FILES);
  const glob = options.glob || '';
  const files = [];
  const notices = [];
  const visitedDirs = new Set();
  const realRoot = fs.realpathSync(rootDir);
  let truncated = false;

  function walk(absDir, depth) {
    if (depth > MAX_DIR_DEPTH || truncated) return;
    let real;
    try {
      real = fs.realpathSync(absDir);
    } catch {
      return;
    }
    if (!isWithinRealRoot(realRoot, real)) {
      notices.push(`Skipped directory symlink escaping scan root: "${normalizePosix(path.relative(rootDir, absDir))}".`);
      return;
    }
    if (visitedDirs.has(real)) return;
    visitedDirs.add(real);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of entries) {
      if (truncated) return;
      const full = path.join(absDir, ent.name);
      let realFull;
      try {
        realFull = fs.realpathSync(full);
      } catch {
        continue;
      }
      if (!isWithinRealRoot(realRoot, realFull)) {
        notices.push(`Skipped symlink escaping scan root: "${normalizePosix(path.relative(rootDir, full))}".`);
        continue;
      }
      if (ent.isDirectory()) {
        if (IGNORED_DIRS.has(ent.name)) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() || ent.isSymbolicLink()) {
        let st;
        try {
          st = fs.statSync(realFull);
        } catch {
          continue;
        }
        if (st.isDirectory()) {
          if (!IGNORED_DIRS.has(ent.name)) walk(full, depth + 1);
          continue;
        }
        if (!st.isFile()) continue;
        if (!isSupportedFilename(ent.name)) continue;
        const rel = normalizePosix(path.relative(rootDir, full));
        if (glob && !matchSimpleGlob(glob, rel)) continue;
        if (files.length >= maxFiles) {
          truncated = true;
          return;
        }
        files.push({ absPath: realFull, relPath: rel, size: st.size });
      }
    }
  }

  walk(rootDir, 0);
  return { files, truncated, maxFiles, realRoot, notices };
}

export function scanSingleFile(absPath, relPath, size, options = {}) {
  const maxBytes = Math.min(Math.max(Number(options.maxBytes ?? MAX_FILE_BYTES), 1024), MAX_FILE_BYTES);
  if (size === 0) {
    return { ok: true, skipped: true, relPath, findings: [], rawSecrets: new Set(), notices: [] };
  }
  if (size > maxBytes) {
    return {
      ok: false,
      exitCode: 2,
      error: `File "${relPath}" (${size} bytes) exceeds maximum safe scan size (${maxBytes} bytes).`,
    };
  }
  let rawBuf;
  try {
    rawBuf = fs.readFileSync(absPath);
  } catch (err) {
    return { ok: false, exitCode: 2, error: `Cannot read file "${relPath}": ${err?.code || err?.message}` };
  }
  const lowName = relPath.toLowerCase();
  const forceText = lowName.endsWith('.har') || lowName.endsWith('.json') || path.basename(lowName).startsWith('.env');
  if (!forceText && isLikelyBinary(rawBuf)) {
    return {
      ok: true,
      skipped: true,
      relPath,
      findings: [],
      rawSecrets: new Set(),
      notices: [`Skipped binary file "${relPath}".`],
    };
  }
  const text = rawBuf.toString('utf8');
  const res = scanTextContent(text, {
    file: relPath,
    scanPii: options.scanPii,
    scanEmails: options.scanEmails,
    entropyThreshold: options.entropyThreshold,
    isHar: lowName.endsWith('.har'),
  });
  return {
    ok: true,
    skipped: false,
    relPath,
    findings: res.findings,
    rawSecrets: res.rawSecrets,
    notices: [],
  };
}

export function scanDirectory(rootDir, options = {}) {
  const { files, truncated, maxFiles, realRoot, notices: discoveryNotices } = collectCandidateFiles(rootDir, options);
  const scannedList = [];
  const allFindings = [];
  const rawSecrets = new Set();
  const notices = [...discoveryNotices];

  if (truncated) {
    notices.push(`Stopped file discovery after max-files ceiling (${maxFiles} files).`);
  }

  for (const f of files) {
    let realTarget;
    try {
      realTarget = fs.realpathSync(f.absPath);
    } catch {
      notices.push(`Skipped unreadable candidate "${f.relPath}".`);
      continue;
    }
    if (!isWithinRealRoot(realRoot, realTarget)) {
      notices.push(`Skipped symlink escaping scan root: "${f.relPath}".`);
      continue;
    }
    const res = scanSingleFile(realTarget, f.relPath, f.size, options);
    if (!res.ok) {
      return res;
    }
    if (res.notices.length > 0) notices.push(...res.notices);
    if (!res.skipped) {
      scannedList.push({ file: f.relPath, findingCount: res.findings.length });
      allFindings.push(...res.findings);
      for (const s of res.rawSecrets) rawSecrets.add(s);
    }
  }

  return {
    ok: true,
    scannedFiles: files.length,
    truncated,
    scannedList,
    findings: allFindings,
    rawSecrets,
    notices,
  };
}
