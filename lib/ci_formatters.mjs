/**
 * Zero-Echo Enterprise CI Output Formatters for RevClamp CordonKey CI Gate:
 * - SARIF v2.1.0 (GitHub Code Scanning ready, zero raw secret snippets)
 * - Strict XML 1.0 JUnit (strips illegal control bytes & lone UTF-16 surrogates, failures <= tests)
 * - JSON & Terminal
 */
import crypto from 'node:crypto';
import { RULE_METADATA } from './dlp_engine.mjs';

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

export function sanitizeXml10(input) {
  const s = String(input ?? '');
  let out = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (
      (code >= 0x00 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0x7f ||
      code === 0xfffe ||
      code === 0xffff
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          out += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    out += s[i];
  }
  return out;
}

export function escapeXml10(input) {
  return sanitizeXml10(input)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function stableFingerprint(f) {
  return crypto
    .createHash('sha256')
    .update(`${f.ruleId}|${f.file}|${f.line}|${f.sha256Prefix}`)
    .digest('hex')
    .slice(0, 32);
}

const PEM_DASH = '-----';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN[\\t ]+(?:[A-Z0-9_-]{1,24}[\\t ]+){0,3}PRIVATE[\\t _-]+KEY(?:[\\t ]+[A-Z0-9_-]{1,24}){0,2}${PEM_DASH}`,
  'gi'
);
const PEM_END_RE = new RegExp(
  `${PEM_DASH}END[\\t ]+(?:[A-Z0-9_-]{1,24}[\\t ]+){0,3}PRIVATE[\\t _-]+KEY(?:[\\t ]+[A-Z0-9_-]{1,24}){0,2}${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:'].join(''), 'gi');
const PROC_ENCRYPTED_RE = /Proc-Type:[\t ]*4,[\t ]*ENCRYPTED/gi;
const TOKEN_SCRUB_PATTERNS = Object.freeze([
  new RegExp(
    `(?<![A-Za-z0-9_])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,}(?![A-Za-z0-9._:+/-])`,
    'g'
  ),
  new RegExp(
    `(?<![A-Za-z0-9_])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{20,255}|${['github', '_pat_'].join('')}[A-Za-z0-9_]{20,255})(?![A-Za-z0-9_])`,
    'g'
  ),
  new RegExp(
    `(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`,
    'g'
  ),
  new RegExp(
    `(?<![A-Za-z0-9_])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])`,
    'g'
  ),
]);

export function scrubSarifText(rawValue) {
  let out = String(rawValue ?? '').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  if (!out) return '';
  if (out.includes(PEM_DASH)) {
    const lower = out.toLowerCase();
    const endNeedle = `${PEM_DASH}end`;
    let nextEndIdx = lower.indexOf(endNeedle, 0);
    PEM_BEGIN_RE.lastIndex = 0;
    let cursor = 0;
    let rebuilt = '';
    let m;
    while ((m = PEM_BEGIN_RE.exec(out)) !== null) {
      if (m.index < cursor) continue;
      rebuilt += out.slice(cursor, m.index);
      const beginEnd = m.index + m[0].length;
      while (nextEndIdx !== -1 && nextEndIdx < beginEnd) {
        nextEndIdx = lower.indexOf(endNeedle, beginEnd);
      }
      let blockEnd = out.length;
      if (nextEndIdx !== -1) {
        const closeDash = out.indexOf(PEM_DASH, nextEndIdx + 8);
        blockEnd = closeDash !== -1 ? closeDash + PEM_DASH.length : out.length;
      } else {
        let scanPos = beginEnd;
        while (scanPos < out.length) {
          const nl = out.indexOf('\n', scanPos);
          const lineEnd = nl === -1 ? out.length : nl + 1;
          const lineStr = out.slice(scanPos, lineEnd).trim();
          if (lineStr.length === 0 || /^[A-Za-z0-9+/=]{16,}$/.test(lineStr)) {
            scanPos = lineEnd;
            continue;
          }
          break;
        }
        blockEnd = scanPos;
      }
      rebuilt += '[REDACTED:PRIVATE_KEY]';
      cursor = blockEnd;
      PEM_BEGIN_RE.lastIndex = cursor;
    }
    if (cursor > 0) out = rebuilt + out.slice(cursor);
  }
  for (const auxRe of [PEM_END_RE, PUTTY_KEY_RE, PROC_ENCRYPTED_RE]) {
    auxRe.lastIndex = 0;
    out = out.replace(auxRe, '[REDACTED:PRIVATE_KEY]');
  }
  for (const tokRe of TOKEN_SCRUB_PATTERNS) {
    tokRe.lastIndex = 0;
    out = out.replace(tokRe, '[REDACTED:SECRET]');
  }
  out = out.replace(/\b(Bearer[\t ]+)[A-Za-z0-9._~+/=-]{16,}/gi, '$1[REDACTED:SECRET]');
  return out;
}

function sanitizeSarifUri(rawPath, fallback = 'workspace') {
  const scrubbed = scrubSarifText(rawPath);
  const cleaned = scrubbed
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const parts = cleaned.split('/').filter((seg) => seg && seg !== '.' && seg !== '..');
  return parts.join('/') || fallback;
}

export function formatSarif(report, toolVersion = '1.0.1') {
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const usedRuleIds = [...new Set(findings.map((f) => f.ruleId))].sort();
  const rules = usedRuleIds.map((ruleId) => {
    const safeRuleId = scrubSarifText(ruleId);
    const meta = Object.hasOwn(RULE_METADATA, ruleId)
      ? RULE_METADATA[ruleId]
      : {
          name: safeRuleId,
          short: `CordonKey DLP rule ${safeRuleId}`,
          help: 'Rotate exposed secret or remove sensitive PII from repository files.',
        };
    return {
      id: safeRuleId,
      name: meta.name,
      shortDescription: { text: meta.short },
      help: { text: meta.help },
      properties: {
        tags: ['security', 'dlp', 'secrets', 'pii'],
      },
    };
  });

  const results = findings.map((f) => ({
    ruleId: scrubSarifText(f.ruleId),
    level: sarifLevel(f.severity),
    message: { text: `${scrubSarifText(f.redactedPreview)} ${scrubSarifText(f.message)}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: sanitizeSarifUri(f.file, 'workspace'),
          },
          region: {
            startLine: Math.max(1, Number(f.line || 1)),
            startColumn: Math.max(1, Number(f.column || 1)),
          },
        },
      },
    ],
    partialFingerprints: {
      cordonkeyV1: stableFingerprint(f),
    },
  }));

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'RevClamp CordonKey CI Gate',
            informationUri: 'https://cordonkey.revclamp.com/',
            version: toolVersion,
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}

export function formatJunitXml(report) {
  const byFile = new Map();
  for (const f of report.blockingFindings) {
    const list = byFile.get(f.file) || [];
    list.push(f);
    byFile.set(f.file, list);
  }

  const cases = [];
  let failedCases = 0;

  for (const item of report.scannedList) {
    const errs = byFile.get(item.file) || [];
    const name = escapeXml10(item.file);
    if (errs.length === 0) {
      cases.push(`    <testcase classname="cordonkey.dlp" name="${name}" time="0.001"/>`);
    } else {
      failedCases += 1;
      const first = errs[0];
      const body = escapeXml10(
        errs.map((e) => `[${e.ruleId}] line ${e.line}:${e.column} ${e.redactedPreview} ${e.message}`).join('\n')
      );
      cases.push(
        [
          `    <testcase classname="cordonkey.dlp" name="${name}" time="0.001">`,
          `      <failure message="${escapeXml10(`${first.redactedPreview} ${first.message}`)}" type="${escapeXml10(first.ruleId)}">${body}</failure>`,
          '    </testcase>',
        ].join('\n')
      );
    }
  }

  const scannedFilesSet = new Set(report.scannedList.map((x) => x.file));
  for (const [file, errs] of byFile.entries()) {
    if (scannedFilesSet.has(file)) continue;
    failedCases += 1;
    const first = errs[0];
    const body = escapeXml10(
      errs.map((e) => `[${e.ruleId}] line ${e.line}:${e.column} ${e.redactedPreview} ${e.message}`).join('\n')
    );
    cases.push(
      [
        `    <testcase classname="cordonkey.dlp" name="${escapeXml10(file)}" time="0.001">`,
        `      <failure message="${escapeXml10(`${first.redactedPreview} ${first.message}`)}" type="${escapeXml10(first.ruleId)}">${body}</failure>`,
        '    </testcase>',
      ].join('\n')
    );
  }

  if (cases.length === 0) {
    cases.push('    <testcase classname="cordonkey.dlp" name="dlp-empty-scan" time="0.001"/>');
  }
  const totalTests = cases.length;
  const failureCount = failedCases;

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="RevClamp CordonKey CI Gate" tests="${totalTests}" failures="${failureCount}" errors="0">`,
    `  <testsuite name="CordonKey Secret &amp; PII DLP Gate (fail-severity &gt;= ${escapeXml10(report.failSeverity)})" tests="${totalTests}" failures="${failureCount}" errors="0" timestamp="${escapeXml10(report.evaluatedAt)}">`,
    ...cases,
    '  </testsuite>',
    '</testsuites>',
    '',
  ].join('\n');
}

export function formatTerminal(report) {
  const lines = [
    `RevClamp CordonKey CI Gate: ${report.passed ? 'PASS' : 'FAIL'}`,
    `Policy:   fail-severity >= ${report.failSeverity} | scan-pii=${report.scanPii} | entropy >= ${report.entropyThreshold}`,
    `Scanned:  ${report.scannedFiles} file(s) | ${report.findings.length} finding(s) (${report.blockingFindings.length} blocking, ${report.waivedCount} waived)`,
  ];
  if (report.licenseBanner) {
    lines.push(`License:  ${report.licenseBanner}`);
  }
  if (report.findings.length > 0) {
    lines.push('');
    lines.push('Findings (zero-echo redacted):');
    for (const f of report.findings.slice(0, 50)) {
      lines.push(
        `  - [${f.severity.toUpperCase()}] [${f.ruleId}] ${f.file}:${f.line}:${f.column} ${f.redactedPreview} sha256:${f.sha256Prefix}`
      );
    }
    if (report.findings.length > 50) {
      lines.push(`  ... and ${report.findings.length - 50} additional finding(s)`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function formatJson(report) {
  return JSON.stringify(report, null, 2) + '\n';
}
