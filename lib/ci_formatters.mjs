/**
 * Zero-Echo Enterprise CI Output Formatters for RevClamp CordonKey CI Gate:
 * - SARIF v2.1.0 (GitHub Code Scanning ready, zero raw secret snippets)
 * - Strict XML 1.0 JUnit (strips illegal control bytes & lone UTF-16 surrogates, failures <= tests)
 * - JSON & Terminal
 */
import crypto from 'node:crypto';
import {
  KEYED_HMAC_RULE_IDS,
  OWASP_FORMULA_RE,
  RULE_METADATA,
  scrubSensitiveText,
  stripControlAndSurrogates,
  stripInvisibleUnicode,
} from './dlp_engine.mjs';

export { OWASP_FORMULA_RE };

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
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x200e ||
      code === 0x200f ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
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
  return sanitizeXml10(scrubSarifText(input))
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

function safePercentDecodeBounded(raw, maxPasses = 3) {
  let cur = String(raw ?? '');
  for (let pass = 0; pass < maxPasses; pass += 1) {
    if (!cur.includes('%')) break;
    const len = cur.length;
    let out = '';
    let i = 0;
    let changed = false;
    while (i < len) {
      if (cur.charCodeAt(i) === 37 && i + 2 < len) {
        const bytes = [];
        let j = i;
        while (j + 2 < len && cur.charCodeAt(j) === 37) {
          const hex = cur.slice(j + 1, j + 3);
          if (!/^[0-9A-Fa-f]{2}$/.test(hex)) break;
          bytes.push(parseInt(hex, 16));
          j += 3;
        }
        if (bytes.length > 0) {
          try {
            out += new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
            changed = true;
          } catch {
            out += cur.slice(i, j);
          }
          i = j;
          continue;
        }
      }
      out += cur[i];
      i += 1;
    }
    if (!changed) break;
    cur = out;
  }
  return cur;
}

export function scrubSarifText(rawValue) {
  return scrubSensitiveText(rawValue);
}

/**
 * Recursively transforms all string leaves in a plain report object (bounded depth <= 32).
 */
export function deepSanitizeStrings(value, transformFn = scrubSarifText, depth = 0) {
  if (depth > 32) return value;
  if (typeof value === 'string') return transformFn(value);
  if (Array.isArray(value)) {
    return value.map((item) => deepSanitizeStrings(item, transformFn, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = deepSanitizeStrings(v, transformFn, depth + 1);
    }
    return out;
  }
  return value;
}

export function escapeCsvCell(val) {
  const scrubbed = scrubSarifText(val);
  const cleaned = stripControlAndSurrogates(scrubbed);
  const singleLine = cleaned.replace(/[\r\n\t\u2028\u2029]+/g, ' ');
  const neutralized =
    OWASP_FORMULA_RE.test(cleaned) || OWASP_FORMULA_RE.test(singleLine) ? `'${singleLine}` : singleLine;
  if (/[",]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function sanitizeSarifUri(rawPath, fallback = 'workspace') {
  const decoded = safePercentDecodeBounded(String(rawPath ?? ''), 3)
    .replace(/\\/g, '/')
    .replace(/^file:\/+/i, '')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const parts = decoded
    .split('/')
    .map((seg) => stripControlAndSurrogates(seg))
    .filter((seg) => {
      const check = stripInvisibleUnicode(seg).trim();
      return check && check !== '.' && check !== '..';
    });
  return stripControlAndSurrogates(scrubSarifText(parts.join('/'))) || fallback;
}

export function formatSarif(report, toolVersion = '1.0.4') {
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
            informationUri: 'https://cordonkey-cli.revclamp.com/',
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

function escapeMarkdownHtml(rawValue) {
  const cleaned = sanitizeXml10(stripControlAndSurrogates(scrubSarifText(rawValue))).replace(
    /[\t\r\n\u2028\u2029]+/g,
    ' '
  );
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

export function formatMarkdown(report) {
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const blockingFindings = Array.isArray(report?.blockingFindings) ? report.blockingFindings : [];
  const notices = Array.isArray(report?.notices) ? report.notices : [];
  const lines = [
    `## RevClamp CordonKey CI Gate: ${report?.passed ? 'PASS' : 'FAIL'}`,
    '',
    `- **Policy:** \`fail-severity >= ${escapeMarkdownHtml(report?.failSeverity ?? 'high')}\` | **PII Scan:** \`${Boolean(report?.scanPii)}\` | **Entropy:** \`>= ${Number(report?.entropyThreshold ?? 4.5)}\``,
    `- **Scanned:** ${Number(report?.scannedFiles ?? 0)} file(s) | **Findings:** ${findings.length} total (${blockingFindings.length} blocking, ${Number(report?.waivedCount ?? 0)} waived)`,
  ];
  if (report?.licenseBanner) {
    lines.push(`- **License:** ${escapeMarkdownHtml(report.licenseBanner)}`);
  }
  if (findings.length > 0) {
    lines.push('');
    lines.push('| Severity | Rule | Location | Preview | Fingerprint | Summary |');
    lines.push('|---|---|---|---|---|---|');
    for (const f of findings) {
      lines.push(
        `| **${escapeMarkdownHtml(String(f.severity || '').toUpperCase())}** | <code>${escapeMarkdownHtml(f.ruleId)}</code> | <code>${escapeMarkdownHtml(f.file)}:${Math.max(1, Number(f.line || 1))}:${Math.max(1, Number(f.column || 1))}</code> | <code>${escapeMarkdownHtml(f.redactedPreview)}</code> | <code>${escapeMarkdownHtml(f.sha256Prefix)}</code> | ${escapeMarkdownHtml(f.message)} |`
      );
    }
  } else {
    lines.push('');
    lines.push('No unredacted secrets or PII findings detected.');
  }
  if (notices.length > 0) {
    lines.push('');
    lines.push('### Notices');
    for (const n of notices) {
      lines.push(`- ${escapeMarkdownHtml(n)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function formatTerminal(report) {
  const cleanLine = (val) =>
    stripControlAndSurrogates(scrubSarifText(val).replace(/[\u0000-\u001f\u007f-\u009f\r\n\u2028\u2029]+/g, ' '));
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const blockingFindings = Array.isArray(report?.blockingFindings) ? report.blockingFindings : [];
  const notices = Array.isArray(report?.notices) ? report.notices : [];
  const lines = [
    `RevClamp CordonKey CI Gate: ${report.passed ? 'PASS' : 'FAIL'}`,
    `Policy:   fail-severity >= ${cleanLine(report.failSeverity)} | scan-pii=${report.scanPii} | entropy >= ${report.entropyThreshold}`,
    `Scanned:  ${report.scannedFiles} file(s) | ${findings.length} finding(s) (${blockingFindings.length} blocking, ${report.waivedCount} waived)`,
  ];
  if (report.licenseBanner) {
    lines.push(`License:  ${cleanLine(report.licenseBanner)}`);
  }
  if (findings.length > 0) {
    lines.push('');
    lines.push('Findings (zero-echo redacted):');
    for (const f of findings.slice(0, 50)) {
      const isHmac =
        String(f.ruleId || '').startsWith('CK_PII_') ||
        KEYED_HMAC_RULE_IDS.has(f.ruleId) ||
        String(f.message || '').includes('(hmac-sha256:');
      const hashTag = isHmac ? 'hmac-sha256' : 'sha256';
      lines.push(
        `  - [${cleanLine(f.severity).toUpperCase()}] [${cleanLine(f.ruleId)}] ${cleanLine(f.file)}:${f.line}:${f.column} ${cleanLine(f.redactedPreview)} ${hashTag}:${cleanLine(f.sha256Prefix)}`
      );
    }
    if (findings.length > 50) {
      lines.push(`  ... and ${findings.length - 50} additional finding(s)`);
    }
  }
  if (notices.length > 0) {
    lines.push('');
    lines.push('Notices:');
    for (const n of notices) {
      lines.push(`  - ${cleanLine(n)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function formatJson(report) {
  return JSON.stringify(deepSanitizeStrings(report, scrubSarifText), null, 2) + '\n';
}
