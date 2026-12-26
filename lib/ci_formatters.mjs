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

export function formatSarif(report, toolVersion = '1.0.1') {
  const usedRuleIds = [...new Set(report.findings.map((f) => f.ruleId))].sort();
  const rules = usedRuleIds.map((ruleId) => {
    const meta = RULE_METADATA[ruleId] || {
      name: ruleId,
      short: `CordonKey DLP rule ${ruleId}`,
      help: 'Rotate exposed secret or remove sensitive PII from repository files.',
    };
    return {
      id: ruleId,
      name: meta.name,
      shortDescription: { text: meta.short },
      help: { text: meta.help },
      properties: {
        tags: ['security', 'dlp', 'secrets', 'pii'],
      },
    };
  });

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: `${f.redactedPreview} ${f.message}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: String(f.file).replace(/\\/g, '/'),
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
