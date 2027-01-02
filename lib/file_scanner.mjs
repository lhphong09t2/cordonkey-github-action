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
import {
  DEFAULT_FINGERPRINT_DOMAIN_KEY,
  isBinaryOrNonUtf8Buffer,
  scanTextContent,
  stripInvisibleUnicode,
} from './dlp_engine.mjs';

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
  '.bash',
  '.zsh',
  '.ps1',
  '.psm1',
  '.psd1',
  '.bat',
  '.cmd',
  '.go',
  '.java',
  '.rb',
  '.php',
  '.cs',
  '.rs',
  '.kt',
  '.kts',
  '.swift',
  '.scala',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
  '.gradle',
  '.groovy',
  '.sbt',
  '.properties',
  '.conf',
  '.cnf',
  '.config',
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
  '.ppk',
  '.asc',
  '.crt',
  '.cer',
  '.pub',
  '.ovpn',
  '.kubeconfig',
  '.plist',
  '.csproj',
  '.vbproj',
  '.props',
  '.targets',
  '.nuspec',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.pgpass',
  '.htpasswd',
  '.dockercfg',
  '.secret',
  '.secrets',
  '.html',
  '.htm',
  '.vue',
  '.svelte',
  '.graphql',
  '.gql',
  '.proto',
  '.http',
  '.rest',
  '.jinja',
  '.j2',
  '.erb',
  '.hbs',
  '.tmpl',
  '.tpl',
]);

const SUPPORTED_EXACT_FILENAMES = new Set([
  '.env',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.pgpass',
  '.htpasswd',
  '.dockercfg',
  '.dockerconfigjson',
  '.yarnrc',
  '.gemrc',
  '.git-credentials',
  '.gitconfig',
  '.boto',
  '.s3cfg',
  '.my.cnf',
  'dockerfile',
  'containerfile',
  'makefile',
  'jenkinsfile',
  'vagrantfile',
  'procfile',
  'gemfile',
  'rakefile',
  'podfile',
  'fastfile',
  'brewfile',
  'caddyfile',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  'id_xmss',
  'credentials',
  'config',
  'kubeconfig',
  'secrets',
  'authorized_keys',
]);

const IGNORED_DIRS = new Set(['.git', 'node_modules', '.hg', '.svn']);

function normalizePosix(relPath) {
  return relPath.split(path.sep).join('/');
}

export function isSupportedFilename(fileName) {
  const low = String(fileName || '').toLowerCase();
  if (!low) return false;
  if (SUPPORTED_EXACT_FILENAMES.has(low)) return true;
  if (low.startsWith('.env.') || low.endsWith('.env')) return true;
  if (low.startsWith('dockerfile.') || low.endsWith('.dockerfile')) return true;
  if (low.startsWith('id_rsa.') || low.startsWith('id_ed25519.') || low.startsWith('id_ecdsa.')) return true;
  const ext = path.extname(low);
  return SUPPORTED_EXTS.has(ext);
}

/**
 * Segment-aware linear-time glob matcher supporting *, ** (zero or more directory segments),
 * ?, comma-separated lists, and optional !exclusion patterns without exponential backtracking.
 */
export function matchSimpleGlob(pattern, candidate) {
  const pat = String(pattern || '').trim();
  if (!pat || pat === '*' || pat === '**/*') return true;
  const parts = pat.split(',').map((s) => s.trim()).filter(Boolean);
  const includes = [];
  const excludes = [];
  for (const p of parts) {
    if (p.startsWith('!') && p.length > 1) {
      excludes.push(p.slice(1).trim());
    } else {
      includes.push(p);
    }
  }
  const included = includes.length === 0 || includes.some((p) => matchOneGlob(p, candidate));
  if (!included) return false;
  if (excludes.some((p) => matchOneGlob(p, candidate))) return false;
  return true;
}

function matchWildcardSegment(pattern, target) {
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

function matchOneGlob(rawPattern, rawText) {
  const pattern = String(rawPattern || '')
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/\/+/g, '/');
  const text = String(rawText || '')
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/\/+/g, '/');
  if (!pattern) return false;
  if (pattern === '*' || pattern === '**' || pattern === '**/*') return true;
  if (!pattern.includes('/')) {
    return matchWildcardSegment(pattern, path.posix.basename(text));
  }
  const rawPatSegs = pattern.split('/').filter(Boolean);
  const pSegs = [];
  for (const s of rawPatSegs) {
    if (s === '**' && pSegs[pSegs.length - 1] === '**') continue;
    pSegs.push(s);
  }
  const textSegs = text.split('/').filter(Boolean);

  let pi = 0;
  let ti = 0;
  let globstarPi = -1;
  let globstarTi = 0;

  while (ti < textSegs.length) {
    if (pi < pSegs.length && pSegs[pi] === '**') {
      globstarPi = pi;
      globstarTi = ti;
      pi += 1;
    } else if (pi < pSegs.length && matchWildcardSegment(pSegs[pi], textSegs[ti])) {
      pi += 1;
      ti += 1;
    } else if (globstarPi !== -1) {
      pi = globstarPi + 1;
      globstarTi += 1;
      ti = globstarTi;
    } else {
      return false;
    }
  }
  while (pi < pSegs.length && pSegs[pi] === '**') pi += 1;
  return pi === pSegs.length;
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
    return { ok: false, exitCode: 2, errorCode: 'ERR_FILE_TOO_LARGE', size: lst.size, error: `File (${lst.size} bytes) exceeds maximum safe scan size (${limit} bytes).` };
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
      return { ok: false, exitCode: 2, errorCode: 'ERR_FILE_TOO_LARGE', size: fdStat.size, error: `File (${fdStat.size} bytes) exceeds maximum safe scan size (${limit} bytes).` };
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
      return { ok: false, exitCode: 2, errorCode: 'ERR_FILE_TOO_LARGE', error: `File exceeds maximum safe scan size (${limit} bytes).` };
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

function isSubtreeIgnoredByGlobs(ignoreGlobs, relDir) {
  if (!ignoreGlobs || ignoreGlobs.length === 0 || !relDir) return false;
  return ignoreGlobs.some((g) => {
    const clean = String(g || '').replace(/\\/g, '/').trim();
    return /(?:^|\/)\*\*$/.test(clean) && matchOneGlob(clean, relDir);
  });
}

function collectCandidateFiles(rootDir, options) {
  const maxFiles = Math.min(Math.max(Number(options.maxFiles ?? DEFAULT_PRO_MAX_FILES), 1), HARD_MAX_FILES);
  const glob = String(options.glob || '').trim();
  const ignoreGlobs = Array.isArray(options.ignoreGlobs)
    ? options.ignoreGlobs.map((g) => stripInvisibleUnicode(g).trim()).filter(Boolean)
    : [];
  const files = [];
  const notices = [];
  const unreadableDirs = [];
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
    const relDirLabel = normalizePosix(path.relative(rootDir, absDir)) || '.';
    try {
      real = fs.realpathSync(absDir);
    } catch (err) {
      notices.push(`Skipped unreadable directory "${relDirLabel}": ${err?.code || 'read error'}.`);
      unreadableDirs.push(relDirLabel);
      return;
    }
    if (!isWithinRealRoot(realRoot, real)) {
      notices.push(`Skipped directory symlink escaping scan root: "${relDirLabel}".`);
      return;
    }
    if (visitedDirs.has(real)) return;
    visitedDirs.add(real);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch (err) {
      notices.push(`Skipped unreadable directory "${relDirLabel}": ${err?.code || 'read error'}.`);
      unreadableDirs.push(relDirLabel);
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const ent of entries) {
      if (truncatedByFiles) return;
      const full = path.join(absDir, ent.name);
      const rel = normalizePosix(path.relative(rootDir, full));
      let realFull;
      try {
        realFull = fs.realpathSync(full);
      } catch (err) {
        if (ignoreGlobs.length > 0 && ignoreGlobs.some((g) => matchSimpleGlob(g, rel))) {
          continue;
        }
        let isSym = false;
        try {
          isSym = fs.lstatSync(full).isSymbolicLink();
        } catch {
          isSym = false;
        }
        if (isSym) {
          notices.push(`Skipped dangling symbolic link: "${rel}".`);
        } else {
          notices.push(`Skipped unreadable entry "${rel}": ${err?.code || 'stat error'}.`);
          unreadableDirs.push(rel);
        }
        continue;
      }
      if (!isWithinRealRoot(realRoot, realFull)) {
        notices.push(`Skipped symlink escaping scan root: "${rel}".`);
        continue;
      }
      if (ent.isDirectory()) {
        if (IGNORED_DIRS.has(stripInvisibleUnicode(ent.name))) continue;
        if (isSubtreeIgnoredByGlobs(ignoreGlobs, rel)) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() || ent.isSymbolicLink()) {
        let st;
        try {
          st = fs.statSync(realFull);
        } catch (err) {
          if (ignoreGlobs.length > 0 && ignoreGlobs.some((g) => matchSimpleGlob(g, rel))) {
            continue;
          }
          notices.push(`Skipped unreadable entry "${rel}": ${err?.code || 'stat error'}.`);
          unreadableDirs.push(rel);
          continue;
        }
        if (st.isDirectory()) {
          if (!IGNORED_DIRS.has(stripInvisibleUnicode(ent.name)) && !isSubtreeIgnoredByGlobs(ignoreGlobs, rel)) {
            walk(full, depth + 1);
          }
          continue;
        }
        if (!st.isFile()) continue;
        if (ignoreGlobs.length > 0 && ignoreGlobs.some((g) => matchSimpleGlob(g, rel))) continue;
        if (glob) {
          if (!matchSimpleGlob(glob, rel)) continue;
        } else if (!isSupportedFilename(ent.name)) {
          continue;
        }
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
  return { files, truncated, truncatedByFiles, truncatedByDepth, unreadableDirs, maxFiles, realRoot, notices };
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
      errorCode: 'ERR_FILE_TOO_LARGE',
      size,
      error: `File "${relPath}" (${size} bytes) exceeds maximum safe scan size (${maxBytes} bytes).`,
    };
  }
  const readRes = readBoundedTextFileSync(absPath, maxBytes);
  if (!readRes.ok) {
    return {
      ok: false,
      exitCode: readRes.exitCode || 2,
      errorCode: readRes.errorCode,
      size: readRes.size,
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
    customRules: options.customRules,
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
  const maxBytes = Math.min(Math.max(Number(options.maxBytes ?? MAX_FILE_BYTES), 1024), MAX_FILE_BYTES);
  const {
    files,
    truncated,
    truncatedByFiles,
    truncatedByDepth,
    unreadableDirs,
    maxFiles,
    realRoot,
    notices: discoveryNotices,
  } = collectCandidateFiles(rootDir, options);
  const scannedList = [];
  const allFindings = [];
  const rawSecrets = new Set();
  const notices = [...discoveryNotices];
  const runPiiSalt = options.piiSalt || options.fingerprintKey || DEFAULT_FINGERPRINT_DOMAIN_KEY;
  const runFingerprintKey = options.fingerprintKey || options.piiSalt || DEFAULT_FINGERPRINT_DOMAIN_KEY;

  if (truncatedByFiles) {
    notices.push(`Stopped file discovery after max-files ceiling (${maxFiles} files).`);
  }

  for (const f of files) {
    if (f.size > maxBytes) {
      notices.push(
        `Skipped oversized file "${f.relPath}" (${f.size} bytes > ${maxBytes} bytes safe scan limit). Exclude via glob negation or Pro policy ignoreGlobs if intentional.`
      );
      continue;
    }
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
      maxBytes,
      piiSalt: runPiiSalt,
      fingerprintKey: runFingerprintKey,
    });
    if (!res.ok) {
      if (res.errorCode === 'ERR_FILE_TOO_LARGE') {
        notices.push(
          `Skipped oversized file "${f.relPath}" (${res.size || f.size} bytes > ${maxBytes} bytes safe scan limit). Exclude via glob negation or Pro policy ignoreGlobs if intentional.`
        );
        continue;
      }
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
    scannedFiles: scannedList.length,
    truncated,
    truncatedByFiles,
    truncatedByDepth,
    unreadableDirs,
    scannedList,
    findings: allFindings,
    rawSecrets,
    notices,
  };
}
