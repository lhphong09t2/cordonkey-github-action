import test from 'node:test';
import assert from 'node:assert/strict';

import { formatSarif, formatJunitXml, sanitizeXml10, scrubSarifText, escapeXml10 } from '../lib/ci_formatters.mjs';
import { safeJsonParse, scanTextContent } from '../lib/dlp_engine.mjs';

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PEM_HDR_RSA = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_RSA = ['-----', 'END ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_CERT = ['-----', 'END ', 'CERTIFICATE-----'].join('');
const FAKE_GH = ['gh', 'p_', 'aBcDeFgHiJkLmNoPqRsTuVwXyZ012345'].join('');
const FAKE_AWS = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
const NOISE = ['', '\x00', '\x07', '\x1B', '\x7F', '\u0085', '\u009B', '\uD800', '\uDC00'];

test('fuzz: scrubSarifText resists spoofed END markers, C1 controls, and 100 KB unclosed PEM', () => {
  const rng = makeRng(0xc02d0101);
  const t0 = performance.now();

  const spoofed = `${PEM_HDR_RSA}\nMIIEpAIBAAKCAQEASECRET1\n${PEM_END_CERT}\nMIIEpAIBAAKCAQEA_LEAKED_KEY_BODY\n${PEM_END_RSA}`;
  const scrubbed = scrubSarifText(spoofed);
  assert.equal(scrubbed.includes('LEAKED_KEY_BODY'), false);
  assert.equal(scrubbed.includes('SECRET1'), false);

  const pBeg = ['-----', 'BEGIN ', 'PRIVATE ', 'KEY-----'].join('');
  const pEnd = ['-----', 'END ', 'PRIVATE ', 'KEY-----'].join('');
  const adj = `${pBeg}\nFIRST_KEY_SECRET\n${pEnd} ${pBeg}\nSECOND_KEY_LEAK\n${pEnd}`;
  const adjScrub = scrubSarifText(adj);
  assert.equal(adjScrub.includes('FIRST_KEY_SECRET'), false);
  assert.equal(adjScrub.includes('SECOND_KEY_LEAK'), false);
  const spoofUncl = scrubSarifText(`${pBeg}\nSECRET_ONE\n${PEM_END_CERT}\nSPOOF_UNCLOSED_LEAK`);
  assert.equal(spoofUncl.includes('SECRET_ONE'), false);
  assert.equal(spoofUncl.includes('SPOOF_UNCLOSED_LEAK'), false);
  assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(sanitizeXml10('\x7f\u0085\u009b\uD800')), false);

  const dlpSpoof = scanTextContent(`${pBeg}\nFIRST_KEY_SECRET\n${PEM_END_CERT}\nSECOND_KEY_LEAK\n${pEnd}`, { filePath: 'a.txt' });
  assert.equal(dlpSpoof.findings.length, 1, 'spoofed END CERTIFICATE must not split private key finding');
  const dlpAdj = scanTextContent(adj, { filePath: 'b.txt' });
  assert.equal(dlpAdj.findings.length, 2, 'adjacent same-line private keys must be detected as 2 separate findings');
  assert.equal(dlpAdj.findings[1].line, 3);

  const unclosed100k = `${PEM_HDR_RSA} `.repeat(4000);
  const t1 = performance.now();
  const res100k = scrubSarifText(unclosed100k);
  assert.ok(performance.now() - t1 < 50);
  assert.ok(res100k.includes('[REDACTED:PRIVATE_KEY]'));

  for (let i = 0; i < 500; i += 1) {
    const n = NOISE[Math.floor(rng() * NOISE.length)];
    const out = scrubSarifText(`${n}item ${i} ${FAKE_GH} ${FAKE_AWS}`);
    assert.equal(out.includes(FAKE_GH), false);
    assert.equal(out.includes(FAKE_AWS), false);
    assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(out), false);
  }
  assert.ok(performance.now() - t0 < 250);
});

test('fuzz: formatSarif, formatJunitXml, escapeXml10, and safeJsonParse safety (500 seeded cases)', () => {
  const rng = makeRng(0xc02d0102);
  const t0 = performance.now();

  const report = {
    scannedList: [{ file: `src/${FAKE_GH}.env` }],
    blockingFindings: [
      {
        ruleId: 'AWS_KEY',
        severity: 'critical',
        file: `src/${FAKE_GH}.env`,
        line: 1,
        column: 1,
        sha256Prefix: 'abcd1234',
        redactedPreview: `${FAKE_AWS}`,
        message: `leak ${FAKE_GH} ${PEM_HDR_RSA}\nSECRETKEYBODY\n${PEM_END_CERT}\nLEAKEDTAIL\n${PEM_END_RSA}`,
      },
    ],
    findings: [
      {
        ruleId: 'AWS_KEY',
        severity: 'critical',
        file: `src/${FAKE_GH}.env`,
        line: 1,
        column: 1,
        sha256Prefix: 'abcd1234',
        redactedPreview: `${FAKE_AWS}`,
        message: `leak ${FAKE_GH} ${PEM_HDR_RSA}\nSECRETKEYBODY\n${PEM_END_CERT}\nLEAKEDTAIL\n${PEM_END_RSA}`,
      },
    ],
  };

  const sarifRaw = formatSarif(report, '1.0.1');
  assert.equal(JSON.parse(sarifRaw).version, '2.1.0');
  assert.equal(sarifRaw.includes(FAKE_GH), false);
  assert.equal(sarifRaw.includes(FAKE_AWS), false);
  assert.equal(sarifRaw.includes('LEAKEDTAIL'), false);

  const junit = formatJunitXml(report);
  assert.equal(junit.includes(FAKE_GH), false);
  assert.equal(junit.includes(FAKE_AWS), false);
  assert.equal(junit.includes('SECRETKEYBODY'), false);
  assert.equal(junit.includes('LEAKEDTAIL'), false);

  for (let i = 0; i < 500; i += 1) {
    const n = NOISE[Math.floor(rng() * NOISE.length)];
    const x = escapeXml10(`${n}${FAKE_GH}<tag attr="&'">${i}`);
    assert.equal(x.includes(FAKE_GH), false);
    assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(x), false);
  }

  const parsed = safeJsonParse('{"ok":true,"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}');
  assert.equal(parsed.ok, true);
  assert.equal(({}).polluted, undefined);
  assert.ok(performance.now() - t0 < 250);
});
