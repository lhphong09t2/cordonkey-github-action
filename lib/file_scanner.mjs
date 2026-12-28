/**
 * Zero-dependency recursive text/config/HAR/export DLP file scanner for RevClamp CordonKey CI Gate.
 *
 * Security & Boundedness Invariants:
 * - Bounded recursion depth <= 32, max files <= 5000, max file size <= 5 MiB (stat before read).
 * - Strict fs.realpathSync root containment + visited-directory loop guard (never reads escaping symlinks).
 * - Binary NUL-byte sniffing skips non-UTF8 binaries cleanly without error spam.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isBinaryOrNonUtf8Buffer, scanTextContent, stripInvisibleUnicode } from './dlp_engine.mjs';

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

function readFdBounded(fd, limit) {
  const chunks = [];
  const chunkSize = Math.min(65536, limit + 1);
  let total = 0;
  while (total <= limit) {
    const want = Math.min(chunkSize, limit + 1 - total);
    const buf = Buffer.allocUnsafe(want);
    const n = fs.readSync(fd, buf, 0, want, null);
    if (n <= 0) break;
    chunks.push(buf.subarray(0, n));
    total += n;
  }
  if (total > limit) {
    const err = new Error('File exceeds maximum safe scan size.');
    err.code = 'EFBIG';
    throw err;
  }
  const merged = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total);
  return new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength);
}

export function readBoundedTextFileSync(absPath, maxBytes = MAX_FILE_BYTES) {
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : MAX_FILE_BYTES;
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch (err) {
    return { ok: false, exitCode: 2, error: err?.code === 'ELOOP' ? 'Refused symbolic link file.' : `Cannot inspect file: ${err?.code || 'read error'}` };
  }
  if (lst.isSymbolicLink()) {
    return { ok: false, exitCode: 2, error: 'Refused symbolic link file.' };
  }
  if (!lst.isFile()) {
    return { ok: false, exitCode: 2, error: 'Refused non-regular file.' };
  }
  if (typeof lst.size !== 'number' || !Number.isFinite(lst.size) || lst.size < 0) {
    return { ok: false, exitCode: 2, error: 'Refused file with invalid size metadata.' };
  }
  if (lst.size === 0) {
    return { ok: true, empty: true, text: '' };
  }
  if (lst.size > limit) {
    return { ok: false, exitCode: 2, error: `File (${lst.size} bytes) exceeds maximum safe scan size (${limit} bytes).` };
  }
  const hasNoFollow = typeof fs.constants?.O_NOFOLLOW === 'number' && fs.constants.O_NOFOLLOW !== 0;
  const readFlags =
    (fs.constants.O_RDONLY || 0) |
    (hasNoFollow ? fs.constants.O_NOFOLLOW : 0) |
    (typeof fs.constants?.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0);
  let fd = -1;
  try {
    fd = fs.openSync(absPath, readFlags);
    const fdStat = fs.fstatSync(fd);
    if (typeof fdStat.isSymbolicLink === 'function' && fdStat.isSymbolicLink()) {
      return { ok: false, exitCode: 2, error: 'Refused symbolic link file.' };
    }
    if (!fdStat.isFile()) {
      return { ok: false, exitCode: 2, error: 'Refused non-regular file.' };
    }
    if (typeof fdStat.size !== 'number' || !Number.isFinite(fdStat.size) || fdStat.size < 0) {
      return { ok: false, exitCode: 2, error: 'Refused file with invalid size metadata.' };
    }
    if (fdStat.size === 0) {
      return { ok: true, empty: true, text: '' };
    }
    if (fdStat.size > limit) {
      return { ok: false, exitCode: 2, error: `File (${fdStat.size} bytes) exceeds maximum safe scan size (${limit} bytes).` };
    }
    const rawBytes = readFdBounded(fd, limit);
    if (isBinaryOrNonUtf8Buffer(rawBytes)) {
      return { ok: true, binary: true, text: '' };
    }
    return { ok: true, empty: false, binary: false, text: new TextDecoder('utf-8', { fatal: true }).decode(rawBytes) };
  } catch (err) {
    if (err?.code === 'ELOOP') {
      return { ok: false, exitCode: 2, error: 'Refused symbolic link file.' };
    }
    if (err?.code === 'EFBIG') {
      return { ok: false, exitCode: 2, error: `File exceeds maximum safe scan size (${limit} bytes).` };
    }
    return { ok: false, exitCode: 2, error: `Cannot read file: ${err?.code || 'read error'}` };
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
}

function collectCandidateFiles(rootDir, options) {
  const maxFiles = Math.min(Math.max(Number(options.maxFiles ?? DEFAULT_PRO_MAX_FILES), 1), HARD_MAX_FILES);
  const glob = options.glob || '';
  const files = [];
  const notices = [];
  const visitedDirs = new Set();
  const realRoot = fs.realpathSync(rootDir);
  let truncated = false;
  let truncatedByFiles = false;
  let truncatedByDepth = false;

  function walk(absDir, depth) {
    if (truncatedByFiles) return;
    if (depth > MAX_DIR_DEPTH) {
      truncated = true;
      if (!truncatedByDepth) {
        truncatedByDepth = true;
        notices.push(`Stopped discovery after maximum directory depth (${MAX_DIR_DEPTH}).`);
      }
      return;
    }
    let real;
    try {
      real = fs.realpathSync(absDir);
    } catch {
      notices.push(`Skipped unreadable directory: "${normalizePosix(path.relative(rootDir, absDir)) || '.'}".`);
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
    } catch (err) {
      notices.push(`Skipped unreadable directory "${normalizePosix(path.relative(rootDir, absDir)) || '.'}": ${err?.code || 'read error'}.`);
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const ent of entries) {
      if (truncatedByFiles) return;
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
        if (IGNORED_DIRS.has(stripInvisibleUnicode(ent.name))) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() || ent.isSymbolicLink()) {
        let st;
        try {
          st = fs.statSync(realFull);
        } catch {
          continue;
        }
        if (st.isDirectory()) {
          if (!IGNORED_DIRS.has(stripInvisibleUnicode(ent.name))) walk(full, depth + 1);
          continue;
        }
        if (!st.isFile()) continue;
        if (!isSupportedFilename(ent.name)) continue;
        const rel = normalizePosix(path.relative(rootDir, full));
        if (glob && !matchSimpleGlob(glob, rel)) continue;
        if (files.length >= maxFiles) {
          truncated = true;
          truncatedByFiles = true;
          return;
        }
        files.push({ absPath: realFull, relPath: rel, size: st.size });
      }
    }
  }

  walk(rootDir, 0);
  return { files, truncated, truncatedByFiles, truncatedByDepth, maxFiles, realRoot, notices };
}

export function scanSingleFile(absPath, relPath, size, options = {}) {
  const maxBytes = Math.min(Math.max(Number(options.maxBytes ?? MAX_FILE_BYTES), 1024), MAX_FILE_BYTES);
  if (typeof size !== 'number' || !Number.isFinite(size) || size < 0) {
    return { ok: false, exitCode: 2, error: `Refused file "${relPath}" with invalid size metadata.` };
  }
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
  const readRes = readBoundedTextFileSync(absPath, maxBytes);
  if (!readRes.ok) {
    return {
      ok: false,
      exitCode: readRes.exitCode || 2,
      error: readRes.error === 'Refused symbolic link file.'
        ? `Refused symbolic link file "${relPath}".`
        : `${readRes.error} (${relPath}).`,
    };
  }
  if (readRes.empty) {
    return { ok: true, skipped: true, relPath, findings: [], rawSecrets: new Set(), notices: [] };
  }
  if (readRes.binary) {
    return {
      ok: true,
      skipped: true,
      relPath,
      findings: [],
      rawSecrets: new Set(),
      notices: [`Skipped binary or non-UTF-8 file "${relPath}".`],
    };
  }
  const lowName = relPath.toLowerCase();
  const res = scanTextContent(readRes.text, {
    file: relPath,
    scanPii: options.scanPii,
    scanEmails: options.scanEmails,
    entropyThreshold: options.entropyThreshold,
    piiSalt: options.piiSalt,
    fingerprintKey: options.fingerprintKey,
    isHar: lowName.endsWith('.har'),
  });
  return {
    ok: true,
    skipped: false,
    relPath,
    findings: res.findings,
    rawSecrets: res.rawSecrets,
    notices: res.notices || [],
  };
}

export function scanDirectory(rootDir, options = {}) {
  const {
    files,
    truncated,
    truncatedByFiles,
    truncatedByDepth,
    maxFiles,
    realRoot,
    notices: discoveryNotices,
  } = collectCandidateFiles(rootDir, options);
  const scannedList = [];
  const allFindings = [];
  const rawSecrets = new Set();
  const notices = [...discoveryNotices];
  const runPiiSalt = options.piiSalt || crypto.randomBytes(32);
  const runFingerprintKey = options.fingerprintKey || crypto.randomBytes(32);

  if (truncatedByFiles) {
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
    const res = scanSingleFile(realTarget, f.relPath, f.size, {
      ...options,
      piiSalt: runPiiSalt,
      fingerprintKey: runFingerprintKey,
    });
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
    truncatedByFiles,
    truncatedByDepth,
    scannedList,
    findings: allFindings,
    rawSecrets,
    notices,
  };
}
