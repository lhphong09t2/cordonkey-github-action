import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  MAX_PR_COMMENT_BYTES,
  MAX_STEP_SUMMARY_BYTES,
  PR_COMMENT_MARKER,
  buildSafeMarkdownReport,
  escapeHtmlMarkdown,
  formatGithubOutputs,
  runCordonKeyAction,
  validateGithubApiUrl,
} from '../lib/action_runner.mjs';
import {
  OWASP_FORMULA_RE,
  computeShannonEntropy,
  hmacSha256Prefix12,
  isLuhnValid,
  redactPemBlocks,
  safeJsonParse,
  scanTextContent,
  scrubSensitiveText,
  sha256Prefix12,
} from '../lib/dlp_engine.mjs';
import { escapeCsvCell, formatJunitXml, formatSarif, formatTerminal, sanitizeSarifUri } from '../lib/ci_formatters.mjs';
import { readBoundedTextFileSync, scanDirectory, scanSingleFile } from '../lib/file_scanner.mjs';
import {
  DEFAULT_PUBLIC_KEY_SPKI_B64,
  signOfflineLicense,
  verifyOfflineLicense,
} from '../lib/license_engine.mjs';

function scanStandaloneSanitization(text) {
  const input = String(text ?? '');
  const patterns = [
    ['AWS_ACCESS_KEY', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ['GITHUB_TOKEN', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g],
    ['STRIPE_LIVE_KEY', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g],
    ['SLACK_TOKEN', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
    ['PEM_PRIVATE_KEY', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g],
    ['LOCAL_WORKSTATION_PATH', /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+|(?<=^|[\s"'=])~\/[A-Za-z0-9._/-]+)/g],
    [
      'INTERNAL_MONOREPO_PATH',
      new RegExp(
        '(?:\\.scratch/(?:dos' + 'siers|sand' + 'boxes)/|boun' + 'ties/' + 'veri' + 'fier\\.mjs)',
        'g'
      ),
    ],
    ['HIDDEN_UNICODE_OR_BIDI', /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g],
    [
      'DELIBERATION_TAG',
      new RegExp('\\[[A-Z]{1,2}\\]:|\\bR\\d+-P[0-2]-\\d+\\b|\\bDEL' + 'IB-T\\d+-\\d+\\b', 'g'),
    ],
  ];
  const hits = [];
  for (const [rule, re] of patterns) {
    let m;
    while ((m = re.exec(input)) !== null) {
      hits.push({ rule, len: m[0].length });
    }
  }
  return hits;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const entryPath = path.join(pkgDir, 'src', 'index.mjs');

function stripAddMaskLines(stdout) {
  return stdout
    .split('\n')
    .filter((line) => !line.startsWith('::add-mask::'))
    .join('\n');
}

function makeSyntheticSecrets() {
  const dash = '-----';
  const pemBegin = [dash, 'BEGIN ', 'RSA ', 'PRIVATE ', 'KEY', dash].join('');
  const pemEnd = [dash, 'END ', 'RSA ', 'PRIVATE ', 'KEY', dash].join('');
  const pemBlock = `${pemBegin}\nMIIEpAIBAAKCAQEAt0xSyntheticPrivateKeyBody998877665544332211\n${pemEnd}`;
  const awsKey = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
  const ghTok = ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
  const atlassianTok = ['AT', 'ATT3x', 'FfGF0SyntheticAtlassianToken9876543210ABC'].join('');
  const stripeKey = ['sk_', 'live_', '51NxSyntheticStripeKey9876543210'].join('');
  const slackTok = ['xo', 'xb-', '123456789012-1234567890123-AbCdEfGhIjKlMnOpQrSt'].join('');
  const longJwt = [
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJzdWIiOiJ1c2VyXzEyMzQ1Njc4OTAiLCJzY29wZSI6ImFkbWluIiwicGFkZGluZyI6Ii' + 'A'.repeat(240) + 'In0',
    'Sig' + 'B'.repeat(96),
  ].join('.');
  const basicB64 = Buffer.from('deploy_admin:SuperSecretBasicPass99!').toString('base64');
  const dbPass = 'Pr0dDbPass_9xYz7788';
  const queryTok = 'qtok_live_998877665544332211';
  const kvPass = 'HardcodedConfigPass_8822!';
  const highEnt = 'v9K!mQ2#pR7@xL4$zW8%nJ3^tY6&bF1*';
  const harCookie = 'JSESSIONID=HarSessionSecret998877665544332211';
  const luhnCard = ['4111', '1111', '1111', '1111'].join('-');
  const ssnVal = ['123', '45', '6789'].join('-');
  const emailVal = 'alice.customer@acmecorp.io';

  return {
    pemBegin,
    pemBlock,
    awsKey,
    ghTok,
    atlassianTok,
    stripeKey,
    slackTok,
    longJwt,
    basicB64,
    dbPass,
    queryTok,
    kvPass,
    highEnt,
    harCookie,
    luhnCard,
    ssnVal,
    emailVal,
  };
}

function buildFixtures() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cordonkey-action-test-'));
  const workspaceDir = path.join(tmp, 'workspace');
  const cleanDir = path.join(workspaceDir, 'clean');
  const leakyDir = path.join(workspaceDir, 'leaky');
  fs.mkdirSync(workspaceDir);
  fs.mkdirSync(cleanDir);
  fs.mkdirSync(leakyDir);

  // Clean config file with safe placeholders, UUID, Git SHA, and SRI hash (must yield 0 findings)
  fs.writeFileSync(
    path.join(cleanDir, '.env.example'),
    [
      'APP_ENV=staging',
      'API_KEY=YOUR_API_KEY',
      'DB_PASSWORD=${DB_PASSWORD}',
      'AUTH_HEADER=Bearer {{secrets.API_TOKEN}}',
      'REQUEST_UUID=550e8400-e29b-41d4-a716-446655440000',
      'GIT_COMMIT=4b825dc642cb6eb9a060e54bf8d69288fbee4904',
      'ASSET_SRI=sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
      'SAFE_CONTACT=docs@example.com',
      '',
    ].join('\n')
  );

  const secrets = makeSyntheticSecrets();
  fs.writeFileSync(
    path.join(leakyDir, '.env.prod'),
    [
      `AWS_ACCESS_KEY_ID=${secrets.awsKey}`,
      `GITHUB_PAT=${secrets.ghTok}`,
      `JIRA_API_TOKEN=${secrets.atlassianTok}`,
      `STRIPE_SECRET=${secrets.stripeKey}`,
      `SLACK_BOT=${secrets.slackTok}`,
      `OIDC_JWT=${secrets.longJwt}`,
      `AUTH_BASIC=Basic ${secrets.basicB64}`,
      `DATABASE_URL=postgres://svc:${secrets.dbPass}@db.prod.internal:5432/app`,
      `WEBHOOK_URL=https://hooks.example.org/cb?token=${secrets.queryTok}`,
      `password=${secrets.kvPass}`,
      `CUSTOM_SIGNING_SALT=${secrets.highEnt}`,
      `CARD_TEST=${secrets.luhnCard}`,
      `EMPLOYEE_SSN=${secrets.ssnVal}`,
      `CUSTOMER_EMAIL=${secrets.emailVal}`,
      '',
    ].join('\n')
  );

  fs.writeFileSync(path.join(leakyDir, 'private.pem'), secrets.pemBlock + '\n');

  // Realistic HAR 1.2 export with Authorization & Cookie headers plus hostile __proto__ key
  const harRaw =
    '{"log":{"version":"1.2","__proto__":{"polluted":true},"entries":[{"request":{"method":"GET","url":"https://api.service.io/v1/me","headers":[{"name":"Authorization","value":"Bearer ' +
    secrets.longJwt +
    '"},{"name":"Cookie","value":"' +
    secrets.harCookie +
    '"}],"cookies":[{"name":"sid","value":"' +
    secrets.harCookie +
    '"}]},"response":{"status":200,"headers":[]}}]}}';
  fs.writeFileSync(path.join(leakyDir, 'capture.har'), harRaw);

  // Ephemeral Ed25519 keypair + valid Team offline .lic
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const teamLic = signOfflineLicense(
    {
      licenseId: 'lic_ck_team_001',
      plan: 'team',
      org: 'Acme AppSec Corp',
      seats: 25,
      issuedAt: '2026-12-01T00:00:00Z',
      expiresAt: '2027-12-11T00:00:00Z',
      graceDays: 14,
      keyId: 'ck-ed25519-test-v1',
    },
    privateKey
  );
  const licJson = JSON.stringify(teamLic, null, 2);
  const licPath = path.join(tmp, 'team.lic');
  fs.writeFileSync(licPath, licJson);

  return { tmp, workspaceDir, cleanDir, leakyDir, secrets, publicKey, privateKey, teamLic, licJson, licPath };
}

test('All 15 DLP detectors, HAR 1.2 deep-scan, prototype pollution guard, safe placeholder suppression, and 512 KiB linear ReDoS ceilings', () => {
  const fx = buildFixtures();
  try {
    // 1. Clean fixture with placeholders, UUID, Git SHA, and SRI hash -> 0 findings
    const cleanText = fs.readFileSync(path.join(fx.cleanDir, '.env.example'), 'utf8');
    const cleanRes = scanTextContent(cleanText, { file: '.env.example', scanPii: true, scanEmails: true });
    assert.equal(cleanRes.findings.length, 0, `Unexpected findings on clean fixture: ${JSON.stringify(cleanRes.findings)}`);

    // 2. Leaky .env + PEM + HAR detect ALL 15 rule classes with ZERO raw secret echo
    const envRes = scanTextContent(fs.readFileSync(path.join(fx.leakyDir, '.env.prod'), 'utf8'), {
      file: '.env.prod',
      scanPii: true,
      scanEmails: true,
      fingerprintKey: 'fixed-fp-key',
    });
    const pemRes = scanTextContent(fs.readFileSync(path.join(fx.leakyDir, 'private.pem'), 'utf8'), { file: 'private.pem' });
    const harRes = scanTextContent(fs.readFileSync(path.join(fx.leakyDir, 'capture.har'), 'utf8'), {
      file: 'capture.har',
      isHar: true,
    });

    const allFindings = [...envRes.findings, ...pemRes.findings, ...harRes.findings];
    const seenRules = new Set(allFindings.map((f) => f.ruleId));
    for (const expectedRule of [
      'CK_PEM_PRIVATE_KEY',
      'CK_AWS_ACCESS_KEY',
      'CK_GITHUB_TOKEN',
      'CK_ATLASSIAN_TOKEN',
      'CK_STRIPE_KEY',
      'CK_SLACK_TOKEN',
      'CK_JWT_TOKEN',
      'CK_BEARER_OR_BASIC_AUTH',
      'CK_URL_CREDENTIAL',
      'CK_KV_SECRET',
      'CK_HAR_AUTH_HEADER',
      'CK_HIGH_ENTROPY_SECRET',
      'CK_PII_PAYMENT_CARD',
      'CK_PII_SSN',
      'CK_PII_EMAIL',
    ]) {
      assert.ok(seenRules.has(expectedRule), `Missing expected rule ${expectedRule}`);
    }

    // Verify full >300-char JWT matched (sha256Prefix matches full unbounded JWT!)
    const jwtFinding = envRes.findings.find((f) => f.ruleId === 'CK_JWT_TOKEN');
    assert.equal(jwtFinding.sha256Prefix, sha256Prefix12(fx.secrets.longJwt));

    // Verify Basic auth matched full base64 including trailing '==' padding (zero trailing == leak)
    const basicFinding = envRes.findings.find((f) => f.ruleId === 'CK_BEARER_OR_BASIC_AUTH');
    assert.equal(basicFinding.sha256Prefix, sha256Prefix12(fx.secrets.basicB64));

    // Verify value-only span for password=<secret> and identical-key/value password=password
    const kvFinding = envRes.findings.find((f) => f.ruleId === 'CK_KV_SECRET');
    assert.equal(kvFinding.sha256Prefix, hmacSha256Prefix12(fx.secrets.kvPass, 'fixed-fp-key'));
    const sameKvRes = scanTextContent('password=password\n', { file: 'same.env', fingerprintKey: 'fixed-fp-key' });
    assert.equal(sameKvRes.findings[0].column, 10);
    assert.equal(sameKvRes.findings[0].sha256Prefix, hmacSha256Prefix12('password', 'fixed-fp-key'));

    // Verify minified single-line Jira JSON export & HAR postData.params + escaped postData.text
    const minifiedJira = '{"issues":[{"key":"SEC-1","fields":{"api_key":"JiraMinifiedExportSecret9988"}}]}';
    const jiraRes = scanTextContent(minifiedJira, { file: 'jira-export.json', fingerprintKey: 'fixed-fp-key' });
    assert.equal(jiraRes.findings.length, 1);
    assert.equal(jiraRes.findings[0].ruleId, 'CK_KV_SECRET');
    assert.equal(jiraRes.findings[0].sha256Prefix, hmacSha256Prefix12('JiraMinifiedExportSecret9988', 'fixed-fp-key'));
    assert.equal(JSON.stringify(jiraRes.findings).includes('JiraMinifiedExportSecret9988'), false);

    const harPostRaw = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://auth.example.org/login',
              headers: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                params: [{ name: 'client_secret', value: 'HarFormParamSecret9911' }],
                text: JSON.stringify({ api_key: 'HarUnescapedBodySecret7722' }),
              },
            },
            response: { status: 200, headers: [] },
          },
        ],
      },
    });
    const harPostRes = scanTextContent(harPostRaw, { file: 'post.har', isHar: true, fingerprintKey: 'fixed-fp-key' });
    const harHashes = new Set(harPostRes.findings.map((f) => f.sha256Prefix));
    assert.ok(harHashes.has(hmacSha256Prefix12('HarFormParamSecret9911', 'fixed-fp-key')));
    assert.ok(harHashes.has(hmacSha256Prefix12('HarUnescapedBodySecret7722', 'fixed-fp-key')));
    assert.equal(JSON.stringify(harPostRes.findings).includes('HarFormParamSecret9911'), false);
    assert.equal(JSON.stringify(harPostRes.findings).includes('HarUnescapedBodySecret7722'), false);

    // Verify zero prototype pollution from HAR JSON
    assert.equal(({}).polluted, undefined);
    const parsedSafe = safeJsonParse('{"__proto__":{"x":1},"ok":true}');
    assert.equal(parsedSafe.ok, true);
    assert.equal(Object.hasOwn(parsedSafe, '__proto__'), false);

    // Verify Luhn & entropy helpers directly
    assert.equal(isLuhnValid('4111-1111-1111-1111'), true);
    assert.equal(isLuhnValid('4111-1111-1111-1112'), false);
    assert.ok(computeShannonEntropy(fx.secrets.highEnt) >= 4.5);

    // 3. Zero-echo check on serialized findings array
    const serialized = JSON.stringify(allFindings);
    for (const secretVal of [
      fx.secrets.awsKey,
      fx.secrets.ghTok,
      fx.secrets.atlassianTok,
      fx.secrets.stripeKey,
      fx.secrets.slackTok,
      fx.secrets.longJwt,
      fx.secrets.basicB64,
      fx.secrets.dbPass,
      fx.secrets.queryTok,
      fx.secrets.kvPass,
      fx.secrets.highEnt,
      fx.secrets.harCookie,
      fx.secrets.luhnCard,
      fx.secrets.ssnVal,
      fx.secrets.emailVal,
      'MIIEpAIBAAKCAQEAt0xSyntheticPrivateKeyBody',
    ]) {
      assert.equal(serialized.includes(secretVal), false, 'Raw secret must NEVER appear in serialized findings');
    }

    // 4. 512 KiB adversarial ReDoS ceilings (< 250ms each): truncated PEM, long URL dots, long JWT-like prefix
    const truncatedPem512k = fx.secrets.pemBegin + '\n' + 'A'.repeat(512 * 1024);
    const t1 = performance.now();
    const r1 = scanTextContent(truncatedPem512k, { file: 'trunc.pem' });
    assert.ok(performance.now() - t1 < 250, 'Truncated 512 KiB PEM scan must finish < 250ms');
    assert.equal(r1.findings.length, 1);

    const urlDots512k = 'https://' + 'a.'.repeat(250 * 1024) + 'example.com/path';
    const t2 = performance.now();
    scanTextContent(urlDots512k, { file: 'dots.txt' });
    assert.ok(performance.now() - t2 < 250, '512 KiB URL dot flood must finish < 250ms');

    const jwtNoise512k = 'eyJ' + 'A'.repeat(250 * 1024) + '.eyJ' + 'B'.repeat(250 * 1024);
    const t3 = performance.now();
    scanTextContent(jwtNoise512k, { file: 'jwt_noise.txt' });
    assert.ok(performance.now() - t3 < 250, '512 KiB partial JWT flood must finish < 250ms');

    // 5. Bounded key-value line scan ReDoS ceilings (< 150ms) + plain-English Basic prose suppression
    const kvNoSep512k = 'secret'.repeat(87000);
    const t4 = performance.now();
    const r4 = scanTextContent(kvNoSep512k, { file: 'kv_nosep.txt' });
    assert.ok(performance.now() - t4 < 150, '512 KiB secret flood without separator must finish < 150ms');
    assert.equal(r4.findings.length, 0);

    const kvLongKey = 'secret'.repeat(20000) + '=val';
    const t5 = performance.now();
    scanTextContent(kvLongKey, { file: 'kv_longkey.txt' });
    assert.ok(performance.now() - t5 < 150, 'Long secret-repeated key assignment must finish < 150ms');

    const proseRes = scanTextContent('Basic incompatibilities are expected when migrating legacy adapters.\n', {
      file: 'notes.md',
    });
    assert.equal(proseRes.findings.length, 0, 'Plain English prose after Basic must not trigger auth finding');

    // 6. HAR base64 response.content.text + base64 request.postData.text decoded & scanned with zero raw secret echo
    const respAwsSecret = ['AK', 'IA', 'HARRESPBASE64KEY9'].join('').slice(0, 20);
    const reqGhSecret = ['gh', 'p_', 'HarReqBase64Token0123456789abcdefgh'].join('');
    const harB64Raw = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://api.example.org/upload',
              headers: [],
              postData: {
                mimeType: 'application/json',
                encoding: 'base64',
                text: Buffer.from(JSON.stringify({ token: reqGhSecret }), 'utf8').toString('base64'),
              },
            },
            response: {
              status: 200,
              headers: [],
              content: {
                mimeType: 'application/json',
                encoding: 'base64',
                text: Buffer.from(JSON.stringify({ awsKey: respAwsSecret }), 'utf8').toString('base64'),
              },
            },
          },
        ],
      },
    });
    const harB64Res = scanTextContent(harB64Raw, { file: 'b64.har', isHar: true });
    const harB64Hashes = new Set(harB64Res.findings.map((f) => f.sha256Prefix));
    assert.ok(harB64Hashes.has(sha256Prefix12(respAwsSecret)), 'HAR base64 response.content.text AWS key must be detected');
    assert.ok(harB64Hashes.has(sha256Prefix12(reqGhSecret)), 'HAR base64 request.postData.text GitHub token must be detected');
    const harB64Json = JSON.stringify(harB64Res.findings);
    assert.equal(harB64Json.includes(respAwsSecret), false);
    assert.equal(harB64Json.includes(reqGhSecret), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Zero-echo proof across all 8 output surfaces (stdout, stderr, GITHUB_OUTPUT, SUMMARY, SARIF, JUnit, JSON, PR comment) and ::add-mask:: secret isolation', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const outFile = path.join(fx.tmp, 'gh_out.txt');
    const sumFile = path.join(fx.tmp, 'gh_sum.md');
    const evFile = path.join(fx.tmp, 'pr_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 88 } }));

    const canaryGhTok = ['tok', '_ck_canary_', '9988776655'].join('');
    const canaryEnvLic = ['lic', '_ck_env_canary_', '1122334455'].join('');

    const postedComments = [];
    const mockFetch = async (url, init) => {
      if (init.method === 'GET') {
        return { status: 200, headers: new Headers(), json: async () => [] };
      }
      postedComments.push({ method: init.method, url, body: JSON.parse(init.body).body });
      return { status: 201, headers: new Headers(), json: async () => ({ id: 501 }) };
    };

    const res = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: mockFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        REVCLAVE_LICENSE_KEY: canaryEnvLic,
        'INPUT_LICENSE-KEY': fx.licJson,
        'INPUT_GITHUB-TOKEN': canaryGhTok,
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_SCAN-EMAILS': 'true',
        INPUT_PATH: 'leaky',
        'INPUT_SARIF-FILE': 'reports/ck.sarif',
        'INPUT_JUNIT-FILE': 'reports/ck.xml',
        'INPUT_JSON-FILE': 'reports/ck.json',
      },
    });
    assert.equal(res.exitCode, 1);
    assert.equal(res.outputs.passed, 'false');
    assert.equal(res.outputs.tier, 'team');

    // Verify ::add-mask:: lines come FIRST for env secrets only (NEVER raw repo secrets!)
    const outLines = res.stdout.trimEnd().split('\n');
    const firstNonMask = outLines.findIndex((l) => !l.startsWith('::add-mask::'));
    assert.ok(firstNonMask > 0);
    const maskBlock = outLines.slice(0, firstNonMask).join('\n');
    assert.ok(maskBlock.includes(`::add-mask::${canaryGhTok}`));
    assert.ok(maskBlock.includes(`::add-mask::${canaryEnvLic}`));
    assert.ok(maskBlock.includes(`::add-mask::${fx.teamLic.signature}`));
    assert.ok(maskBlock.includes(`::add-mask::${fx.teamLic.licenseId}`));
    assert.equal(maskBlock.includes(fx.secrets.awsKey), false, 'Repo secrets must never be echoed into stdout even via add-mask');

    const surfaces = {
      stdoutAll: stripAddMaskLines(res.stdout),
      stderr: res.stderr,
      githubOutput: fs.readFileSync(outFile, 'utf8'),
      stepSummary: fs.readFileSync(sumFile, 'utf8'),
      sarif: fs.readFileSync(path.join(fx.workspaceDir, 'reports/ck.sarif'), 'utf8'),
      junit: fs.readFileSync(path.join(fx.workspaceDir, 'reports/ck.xml'), 'utf8'),
      json: fs.readFileSync(path.join(fx.workspaceDir, 'reports/ck.json'), 'utf8'),
      prComment: postedComments[0]?.body || '',
    };

    // Validate SARIF v2.1.0 & JUnit XML 1.0 structure (failures <= tests)
    const sarifObj = JSON.parse(surfaces.sarif);
    assert.equal(sarifObj.version, '2.1.0');
    assert.ok(sarifObj.runs[0].results.length >= 15);
    assert.match(surfaces.junit, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    const jm = surfaces.junit.match(/<testsuite\b[^>]*\btests="(\d+)"[^>]*\bfailures="(\d+)"/);
    assert.ok(jm && Number(jm[2]) <= Number(jm[1]) && Number(jm[2]) === 3);
    assert.doesNotThrow(() => JSON.parse(surfaces.json), 'Pretty .lic must not corrupt JSON output');

    // Verify ZERO raw repo secrets AND ZERO env secrets across ALL 8 output surfaces
    const forbiddenTokens = [
      canaryGhTok,
      canaryEnvLic,
      fx.teamLic.signature,
      fx.secrets.awsKey,
      fx.secrets.ghTok,
      fx.secrets.atlassianTok,
      fx.secrets.stripeKey,
      fx.secrets.slackTok,
      fx.secrets.longJwt,
      fx.secrets.basicB64,
      fx.secrets.dbPass,
      fx.secrets.queryTok,
      fx.secrets.kvPass,
      fx.secrets.highEnt,
      fx.secrets.harCookie,
      fx.secrets.luhnCard,
      fx.secrets.ssnVal,
      fx.secrets.emailVal,
      'MIIEpAIBAAKCAQEAt0xSyntheticPrivateKeyBody',
    ];
    for (const [surfaceName, text] of Object.entries(surfaces)) {
      for (const secret of forbiddenTokens) {
        assert.equal(text.includes(secret), false, `Secret leaked into ${surfaceName}`);
      }
    }
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Pro policy-file SHA-256 waivers, Free <=25-file cap, pinned Ed25519 key, zero env pubkey override, and default 0-byte network egress', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const forbidNetwork = async () => {
      throw new Error('ZERO_EGRESS_VIOLATION');
    };

    // 1. Pinned 44-byte Ed25519 SPKI DER public key check
    const spkiBuf = Buffer.from(DEFAULT_PUBLIC_KEY_SPKI_B64, 'base64');
    assert.equal(spkiBuf.length, 44);
    assert.equal(crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' }).asymmetricKeyType, 'ed25519');

    // 2. Single-file Free Core scan with 0 outbound network calls
    const freeSingle = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean/.env.example' },
    });
    assert.equal(freeSingle.exitCode, 0, freeSingle.stderr || freeSingle.stdout);
    assert.equal(freeSingle.outputs.tier, 'free');
    assert.equal(freeSingle.outputs.mode, 'single');

    // 3. Free <=25-file evaluation cap (25 passes, 26 fails closed)
    const capDir = path.join(fx.workspaceDir, 'cap25');
    fs.mkdirSync(capDir);
    for (let i = 1; i <= 25; i += 1) {
      fs.writeFileSync(path.join(capDir, `cfg_${String(i).padStart(2, '0')}.env`), 'APP_ENV=prod\n');
    }
    const eval25 = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'cap25' },
    });
    assert.equal(eval25.exitCode, 0);
    assert.equal(eval25.outputs.tier, 'demo-eval');

    fs.writeFileSync(path.join(capDir, 'cfg_26.env'), 'APP_ENV=prod\n');
    const eval26 = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'cap25' },
    });
    assert.equal(eval26.exitCode, 2);

    // 4. Pro offline .lic unlocks >25 files AND SHA-256 waiver policy-file (blocked without Pro license)
    const awsOnlyFile = path.join(fx.workspaceDir, 'waivable.env');
    fs.writeFileSync(awsOnlyFile, `AWS_ACCESS_KEY_ID=${fx.secrets.awsKey}\n`);
    const policyPath = path.join(fx.workspaceDir, 'policy.json');
    fs.writeFileSync(
      policyPath,
      JSON.stringify({ allowlistSha256Prefixes: [sha256Prefix12(fx.secrets.awsKey)] })
    );

    const polNoLic = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'waivable.env', 'INPUT_POLICY-FILE': 'policy.json' },
    });
    assert.equal(polNoLic.exitCode, 2);

    const polWithPro = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'waivable.env',
        'INPUT_POLICY-FILE': 'policy.json',
      },
    });
    assert.equal(polWithPro.exitCode, 0, polWithPro.stderr || polWithPro.stdout);
    assert.equal(polWithPro.outputs['waived-count'], '1');
    assert.equal(polWithPro.outputs['finding-count'], '0');

    // 5. Env pubkey override cannot bypass pinned Ed25519 key; Ed448 & bad graceDays fail closed
    const pubPem = fx.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const envBypass = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        CERTCLAVE_LICENSE_PUBKEY_PEM: pubPem,
        CORDONKEY_LICENSE_PUBKEY_PEM: pubPem,
        INPUT_PATH: 'clean',
      },
    });
    assert.equal(envBypass.exitCode, 2);

    const ed448 = crypto.generateKeyPairSync('ed448');
    assert.equal(verifyOfflineLicense(fx.teamLic, { publicKey: ed448.publicKey, nowDate: now }).valid, false);
    assert.equal(verifyOfflineLicense({ ...fx.teamLic, graceDays: 99 }, { publicKey: fx.publicKey, nowDate: now }).status, 'INVALID_GRACE_DAYS');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Action runner hardening: action.yml defaults injection, dangling symlink & symlinked workspace, license-file containment, SSRF & 2-page Link pagination, EISDIR, scrub-before-escape/truncate caps, single-dir refusal, GITHUB_TOKEN mask & subprocess', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');

    // 1. Dynamically parse ALL non-empty defaults from action.yml and inject as INPUT_<UPPER-HYPHEN>
    const actionYmlText = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
    const injectedDefaults = {};
    let curInput = null;
    for (const line of actionYmlText.split('\n')) {
      const m = line.match(/^  ([a-z0-9-]+):\s*$/);
      if (m) {
        curInput = m[1];
        continue;
      }
      if (/^[a-z]/.test(line)) {
        curInput = null;
        continue;
      }
      if (curInput) {
        const dm = line.match(/^\s+default:\s*'([^']*)'\s*$/);
        if (dm && dm[1] !== '') {
          injectedDefaults[`INPUT_${curInput.toUpperCase()}`] = dm[1];
        }
      }
    }
    const runnerDefaultsRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { ...injectedDefaults, GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean' },
    });
    assert.equal(runnerDefaultsRes.exitCode, 0, runnerDefaultsRes.stderr || runnerDefaultsRes.stdout);
    assert.equal(runnerDefaultsRes.outputs.tier, 'demo-eval');

    // 2a. Dangling symlink write escape -> exit 2 AND outside file never created
    const outsideDir = path.join(fx.tmp, 'outside_area');
    fs.mkdirSync(outsideDir);
    const outsideTarget = path.join(outsideDir, 'escaped.sarif');
    fs.symlinkSync(outsideTarget, path.join(fx.workspaceDir, 'dangling.sarif'));
    const dangRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean', 'INPUT_SARIF-FILE': 'dangling.sarif' },
    });
    assert.equal(dangRes.exitCode, 2);
    assert.equal(fs.existsSync(outsideTarget), false);

    // 2b. Symlinked workspace alias -> normal relative SARIF write succeeds (exit 0)
    const wsLink = path.join(fx.tmp, 'ws_alias');
    fs.symlinkSync(fx.workspaceDir, wsLink);
    const symWsRes = await runCordonKeyAction({
      cwd: wsLink,
      nowDate: now,
      env: { GITHUB_WORKSPACE: wsLink, INPUT_PATH: 'clean', 'INPUT_SARIF-FILE': 'out/sym.sarif' },
    });
    assert.equal(symWsRes.exitCode, 0, symWsRes.stderr || symWsRes.stdout);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'out/sym.sarif')), true);

    // 3. Uncontained relative license-file -> exit 2 AND zero lines in ::add-mask::/stdout/stderr
    const hostVaultTok = ['VAULT', '_OUTSIDE_SECRET_', '77665544'].join('');
    fs.writeFileSync(path.join(outsideDir, 'host_secret.txt'), `TOKEN=${hostVaultTok}\n`);
    const licEscRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean', 'INPUT_LICENSE-FILE': '../outside_area/host_secret.txt' },
    });
    assert.equal(licEscRes.exitCode, 2);
    assert.equal(licEscRes.stdout.includes(hostVaultTok), false);
    assert.equal(licEscRes.stderr.includes(hostVaultTok), false);

    // 3b. On shared self-hosted runners (GITHUB_WORKSPACE + RUNNER_TEMP set), os.tmpdir() outside both is refused fail-closed
    const runnerTempDir = path.join(fx.tmp, 'runner_temp');
    fs.mkdirSync(runnerTempDir);
    const tmpOutsideLic = path.join(fx.tmp, 'team.lic');
    const sharedTmpRefused = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: runnerTempDir,
        INPUT_PATH: 'clean',
        'INPUT_LICENSE-FILE': tmpOutsideLic,
      },
    });
    assert.equal(sharedTmpRefused.exitCode, 2, 'Absolute license-file in shared os.tmpdir() outside workspace and RUNNER_TEMP must fail closed');

    const runnerTempLic = path.join(runnerTempDir, 'team.lic');
    fs.copyFileSync(tmpOutsideLic, runnerTempLic);
    const runnerTempAllowed = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: runnerTempDir,
        INPUT_PATH: 'clean',
        'INPUT_LICENSE-FILE': runnerTempLic,
      },
    });
    assert.equal(runnerTempAllowed.exitCode, 0, runnerTempAllowed.stderr || runnerTempAllowed.stdout);

    // 3c. Raw GITHUB_API_URL path traversal (before URL normalization) & NAT64 / IPv4-translated IPv6 blocked
    assert.equal(validateGithubApiUrl('https://api.github.com/v3/../admin').ok, false);
    assert.equal(validateGithubApiUrl('https://api.github.com/v3/%2e%2e/admin').ok, false);
    assert.equal(validateGithubApiUrl('https://[64:ff9b::127.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[64:ff9b:1::10.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[::ffff:0:127.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[0:0:0:0:0:ffff:127.0.0.1]').ok, false);

    // 4a. GITHUB_API_URL SSRF/query injection blocked before fetch (fetchCalls === 0)
    const evFile = path.join(fx.tmp, 'ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 91 } }));
    const ssrfTok = ['tok', '_ssrf_ck_', 'abcdef1234'].join('');
    let ssrfCalls = 0;
    const ssrfRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => {
        ssrfCalls += 1;
        return { status: 200, headers: new Headers(), json: async () => [] };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_API_URL: 'https://169.254.169.254/?leak=1',
        'INPUT_GITHUB-TOKEN': ssrfTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'clean',
      },
    });
    assert.equal(ssrfCalls, 0);
    assert.equal(stripAddMaskLines(ssrfRes.stdout).includes(ssrfTok), false);

    // 4b. Non-JSON HTTP 200 handled cleanly + 2-page Link: rel="next" pagination PATCHes existing comment with redirect: error
    const nonJsonRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => ({
        status: 200,
        headers: new Headers(),
        json: async () => {
          throw new SyntaxError('Unexpected token <');
        },
      }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': ssrfTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'clean',
      },
    });
    assert.equal(nonJsonRes.exitCode, 0);
    assert.ok(nonJsonRes.stdout.includes(`::add-mask::${ssrfTok}`));

    const calls = [];
    const pagedRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async (url, init) => {
        calls.push({ method: init.method, url, redirect: init.redirect });
        if (init.method === 'GET' && !url.includes('page=2')) {
          return {
            status: 200,
            headers: new Headers({
              link: '<https://api.github.com/repos/lhphong09t2/demo-repo/issues/91/comments?per_page=100&page=2>; rel="next"',
            }),
            json: async () => [{ id: 1, body: 'other' }],
          };
        }
        if (init.method === 'GET' && url.includes('page=2')) {
          return {
            status: 200,
            headers: new Headers(),
            json: async () => [{ id: 303, body: `${PR_COMMENT_MARKER}\nprev` }],
          };
        }
        return { status: 200, headers: new Headers(), json: async () => ({ id: 303 }) };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': ssrfTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'clean',
      },
    });
    assert.equal(pagedRes.exitCode, 0);
    assert.equal(calls.length, 3);
    assert.equal(calls[2].method, 'PATCH');
    assert.match(calls[2].url, /\/issues\/comments\/303$/);
    assert.ok(calls.every((c) => c.redirect === 'error'));

    // 5. EISDIR on writeSafeOutputFile returns clean exit 2 with ::add-mask:: flushed
    fs.mkdirSync(path.join(fx.workspaceDir, 'dir_collision'));
    const eisdirRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'clean',
        'INPUT_SARIF-FILE': 'dir_collision',
      },
    });
    assert.equal(eisdirRes.exitCode, 2);
    assert.ok(eisdirRes.stdout.includes(`::add-mask::${fx.teamLic.signature}`));

    // 6. HTML-meta secret scrubbed BEFORE escape & BEFORE final 65,536 B / 1 MiB truncation + XML 1.0 control byte strip + GITHUB_OUTPUT heredoc
    const htmlSec = 'sec<>&"\'ck';
    const scrubFn = (s) => String(s ?? '').split(htmlSec).join('[REDACTED]');
    const bigFindings = [];
    for (let i = 0; i < 650; i += 1) {
      bigFindings.push({
        ruleId: 'CK_KV_SECRET',
        severity: 'high',
        file: `dir-${i}/<script>${htmlSec}.env`,
        line: i + 1,
        column: 1,
        sha256Prefix: '0123456789ab',
        redactedPreview: '[REDACTED_CONFIG_SECRET]',
        message: `Assigned secret in [link](javascript:1) ${htmlSec}`,
      });
    }
    const giantReport = {
      passed: false,
      failSeverity: 'high',
      scanPii: true,
      entropyThreshold: 4.5,
      scannedFiles: 650,
      waivedCount: 0,
      findings: bigFindings,
      blockingFindings: bigFindings,
      notices: [],
    };
    const prMd = buildSafeMarkdownReport(giantReport, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: 'team',
      scrub: scrubFn,
    });
    assert.equal(prMd.includes(htmlSec), false);
    assert.equal(prMd.includes('sec&lt;&gt;&amp;'), false);
    assert.equal(prMd.includes('<script>'), false);
    assert.ok(Buffer.byteLength(prMd, 'utf8') <= MAX_PR_COMMENT_BYTES);
    assert.ok(prMd.startsWith(PR_COMMENT_MARKER));

    // Also test 1 MiB summary cap with 10,000 findings
    const hugeFindings = Array.from({ length: 7000 }, (_, i) => ({
      ruleId: 'CK_KV_SECRET',
      severity: 'high',
      file: `service-cluster-${i}/configs/production-secrets-${i}.env`,
      line: 1,
      column: 1,
      sha256Prefix: 'abcdef012345',
      redactedPreview: '[REDACTED_CONFIG_SECRET]',
      message: `Hardcoded credential detected in file #${i}`,
    }));
    const sumMd = buildSafeMarkdownReport(
      { ...giantReport, scannedFiles: 7000, findings: hugeFindings, blockingFindings: hugeFindings },
      { maxBytes: MAX_STEP_SUMMARY_BYTES, includeMarker: false, tier: 'enterprise', scrub: scrubFn }
    );
    assert.ok(Buffer.byteLength(sumMd, 'utf8') <= MAX_STEP_SUMMARY_BYTES);
    assert.match(sumMd, /truncated to 1048576 bytes limit/i);

    const ctrlXml = formatJunitXml({
      failSeverity: 'high',
      evaluatedAt: '2026-12-25T12:00:00Z',
      scannedList: [{ file: 'bad\x00\x07\x1F\x7F\uD800.env' }],
      blockingFindings: [
        { file: 'bad\x00\x07\x1F\x7F\uD800.env', line: 1, column: 1, ruleId: 'CK_KV_SECRET', redactedPreview: '[REDACTED]', message: 'msg\x01\uDC00' },
        { file: 'bad\x00\x07\x1F\x7F\uD800.env', line: 2, column: 1, ruleId: 'CK_AWS_ACCESS_KEY', redactedPreview: '[REDACTED]', message: 'second' },
      ],
    });
    assert.equal(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uD800-\uDFFF]/.test(ctrlXml), false);
    assert.match(ctrlXml, /tests="1" failures="1"/);

    const escaped = escapeHtmlMarkdown('<img onerror=1>[txt](url)|`code`\x00\uD800');
    assert.equal(/[<>\[\]()`|\x00-\x1f\uD800-\uDFFF]/.test(escaped), false);
    const ghOut = formatGithubOutputs({ 'sarif-file': 'a\npassed=true\nEOF' });
    assert.match(ghOut, /^sarif-file<<REVCLAVE_EOF_[a-f0-9]{32}\n/);

    // 7. mode=single on directory -> fail closed (exit 2) & env.GITHUB_TOKEN masked
    const singleDir = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean', INPUT_MODE: 'single' },
    });
    assert.equal(singleDir.exitCode, 2);

    const envTok = ['ghs', '_env_runner_ck_', '998877'].join('');
    const maskEnvTok = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, GITHUB_TOKEN: envTok, INPUT_PATH: 'clean' },
    });
    assert.equal(maskEnvTok.exitCode, 0);
    assert.ok(maskEnvTok.stdout.includes(`::add-mask::${envTok}`));
    assert.equal(stripAddMaskLines(maskEnvTok.stdout).includes(envTok), false);

    // 8. Real node20 subprocess check on src/index.mjs (0 on clean, 1 on leaky with zero raw secret echo)
    const subClean = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: { PATH: process.env.PATH, GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean' },
    });
    assert.equal(subClean.status, 0, subClean.stderr || subClean.stdout);

    const subLeaky = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: { PATH: process.env.PATH, GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'leaky' },
    });
    assert.equal(subLeaky.status, 1);
    assert.equal(subLeaky.stdout.includes(fx.secrets.awsKey), false);
    assert.equal(subLeaky.stderr.includes(fx.secrets.awsKey), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Static and governance invariants: pure node20 zero-shell action.yml, lhphong09t2 GitHub URLs, pull_request_target security warnings, pure 7-bit ASCII, zero console.log in lib/, and sanitization clean', () => {
  const actionYml = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
  assert.match(actionYml, /name:\s*'RevClamp CordonKey CI Gate'/);
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'src\/index\.mjs'/);
  assert.equal(/using:\s*['"]?composite/i.test(actionYml), false);
  assert.equal(/\$\{\{\s*github\.event\./i.test(actionYml), false);

  const readme = fs.readFileSync(path.join(pkgDir, 'README.md'), 'utf8');
  const securityMd = fs.readFileSync(path.join(pkgDir, 'SECURITY.md'), 'utf8');
  const pkgJson = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8');
  assert.match(readme, /pull_request_target/);
  assert.match(securityMd, /pull_request_target/);
  assert.ok(securityMd.includes('INPUT_LICENSE-KEY') && securityMd.includes('INPUT_GITHUB-TOKEN'));
  assert.match(readme, /uses:\s*lhphong09t2\/cordonkey-github-action@v1/);
  assert.match(pkgJson, /https:\/\/github\.com\/lhphong09t2\/cordonkey-github-action\.git/);
  assert.ok(readme.includes('686752692') && readme.includes('469451228'));

  const runtimeFiles = [
    'src/index.mjs',
    'lib/action_runner.mjs',
    'lib/dlp_engine.mjs',
    'lib/file_scanner.mjs',
    'lib/ci_formatters.mjs',
    'lib/license_engine.mjs',
  ];
  for (const rel of runtimeFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/\bchild_process\b|\bexecSync\b|\bspawnSync\b/.test(src), false, `${rel} must not invoke shell/child_process`);
    if (rel.startsWith('lib/')) {
      assert.equal(/\bconsole\.log\b/.test(src), false, `${rel} must not call console.log`);
    }
  }

  const allFiles = [
    'package.json',
    'action.yml',
    'LICENSE',
    'COMMERCIAL.md',
    'README.md',
    'SECURITY.md',
    ...runtimeFiles,
    'test/action.test.mjs',
  ];
  const licenseTxt = fs.readFileSync(path.join(pkgDir, 'LICENSE'), 'utf8');
  assert.ok(licenseTxt.startsWith('MIT License\n\nCopyright (c) 2026 RevClamp'));
  assert.equal(/Commercial Terms/i.test(licenseTxt), false, 'LICENSE must stay standalone SPDX MIT');

  const personalToken = ['phon', 'gle'].join('');
  const retiredBrandRe = new RegExp(['cert', 'lens'].join('[-_]?'), 'i');
  const githubOrgRe = new RegExp(['github\\.com/rev', 'clamp|uses:\\s*rev', 'clamp/'].join(''), 'i');
  const forbiddenRe = new RegExp(
    [
      ['Flow', 'Bench'].join('') + '\\s+Lab',
      ['Runs', 'on', 'Atlassian'].join('\\s+'),
      'SOC\\s*2\\s+certified',
    ].join('|'),
    'i'
  );
  const metadataRe = new RegExp(
    '\\[(' + ['G', 'GF', 'O', 'A', 'S', 'SO', 'GO', 'GS', 'X'].join('|') + ')\\]|' +
    ['Rou', 'nd'].join('') + '\\s+[0-9]+|' +
    ['DEL', 'IB-T'].join('') + '|' +
    ['CC-', 'GA-'].join('') + '|' +
    ['SIG', '04-'].join(''),
    'i'
  );

  for (const rel of allFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/[^\x09\x0A\x0D\x20-\x7E]/.test(src), false, `${rel} must be pure 7-bit ASCII`);
    assert.equal(src.toLowerCase().includes(personalToken), false, `${rel} must not contain personal paths`);
    assert.equal(retiredBrandRe.test(src), false, `${rel} must not contain retired brand name`);
    if (!rel.endsWith('.test.mjs')) {
      assert.equal(githubOrgRe.test(src), false, `${rel} must use lhphong09t2 instead of banned GitHub org`);
      assert.equal(forbiddenRe.test(src), false, `${rel} contains forbidden claim`);
      assert.equal(metadataRe.test(src), false, `${rel} contains deliberation metadata`);
      const hits = scanStandaloneSanitization(src);
      assert.deepEqual(hits, [], `${rel} failed standalone sanitization: ${JSON.stringify(hits)}`);
    }
  }
});

test('formatSarif scrubs secrets, handles 100 KB unclosed PEM in <50ms, normalizes URIs, and guards rule lookup', () => {
  const attTok = ['AT', 'ATT3x'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWx';
  const ghpTok = ['gh', 'p'].join('') + '_' + 'B'.repeat(32);
  const awsTok = ['AK', 'IA'].join('') + '1234567890ABCDEF';
  const stripeTok = ['sk_', 'live_'].join('') + 'C'.repeat(24);
  const bearerTok = 'Bearer ' + 'D'.repeat(28);
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemBody = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz+/\n'.repeat(1650);
  const tailMarker = pemBody.slice(-48, -1);

  const t0 = performance.now();
  const raw = formatSarif({
    findings: [
      {
        ruleId: 'toString',
        severity: 'high',
        file: '../../etc/passwd',
        line: 4,
        column: 1,
        sha256Prefix: 'abcdef123456',
        redactedPreview: `${attTok} ${awsTok}`,
        message: `${ghpTok} ${stripeTok} ${bearerTok}\n${pemHdr}\n${pemBody}`,
      },
      {
        ruleId: 'GENERIC_SECRET',
        severity: 'medium',
        file: 'C:\\repo\\..\\config\\.env',
        line: 7,
        column: 2,
        sha256Prefix: '123456abcdef',
        redactedPreview: '[REDACTED:GENERIC_SECRET]',
        message: 'Clean message.',
      },
    ],
  });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `SARIF 100 KB unclosed PEM took ${elapsedMs.toFixed(2)}ms`);
  for (const leaked of [attTok, ghpTok, awsTok, stripeTok, 'D'.repeat(28), pemHdr, tailMarker, '../', 'C:/']) {
    assert.equal(raw.includes(leaked), false, `SARIF leaked ${leaked.slice(0, 12)}`);
  }
  const sarif = JSON.parse(raw);
  const uris = sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
  assert.deepEqual(uris, ['etc/passwd', 'repo/config/.env']);
  assert.equal(sarif.runs[0].results[0].message.text.includes('[REDACTED:PRIVATE_KEY]'), true);
});

test('Adversarial obfuscation (zero-width, percent-encoded), long .env lines, HAR queryString, depth truncation, strict input/policy validation, and symlink env-file refusal', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');

    // 1. Zero-width and BOM obfuscated provider tokens detected with zero raw echo
    const zwAws = 'AK\\u200BIAIOSFODNN7EXAMPLE'.replace('\\u200B', String.fromCharCode(0x200b));
    const zwGh = ['gh', 'p_', String.fromCharCode(0xfeff), 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
    const zwRes = scanTextContent(`AWS=${zwAws}\nGH=${zwGh}\n`, { file: 'obf.env' });
    assert.ok(zwRes.findings.some((f) => f.ruleId === 'CK_AWS_ACCESS_KEY'));
    assert.ok(zwRes.findings.some((f) => f.ruleId === 'CK_GITHUB_TOKEN'));
    assert.ok(zwRes.rawSecrets.has(zwAws));
    assert.ok(zwRes.rawSecrets.has(zwGh));
    assert.equal(JSON.stringify(zwRes.findings).includes(zwAws), false);
    assert.equal(JSON.stringify(zwRes.findings).includes(zwGh), false);

    // 2. Percent-encoded provider token detected with critical severity & raw secret captured
    const pctGh = ['gh', 'p_%41%31b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
    const pctRes = scanTextContent(`TOK=${pctGh}\n`, { file: 'pct.env' });
    assert.ok(pctRes.findings.some((f) => f.ruleId === 'CK_GITHUB_TOKEN'));
    assert.ok(pctRes.rawSecrets.has(pctGh));
    assert.equal(JSON.stringify(pctRes.findings).includes(pctGh), false);

    // 3. >8192-char .env line still catches leading key assignment without ReDoS
    const longLineSecret = 'LongLineSecretVal_9988!';
    const longEnv = `api_key=${longLineSecret} # ${'z'.repeat(8500)}\n`;
    const t0 = performance.now();
    const longRes = scanTextContent(longEnv, { file: '.env', fingerprintKey: 'fixed-fp-key' });
    assert.ok(performance.now() - t0 < 100);
    assert.ok(
      longRes.findings.some(
        (f) => f.ruleId === 'CK_KV_SECRET' && f.sha256Prefix === hmacSha256Prefix12(longLineSecret, 'fixed-fp-key')
      )
    );
    assert.equal(JSON.stringify(longRes.findings).includes(longLineSecret), false);

    // 4. HAR request.queryString sensitive param & embedded provider token in generic param
    const qsSecret = 'HarQsSecretValue99887766';
    const qsAws = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
    const harQs = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: 'https://api.example.org/data',
              headers: [],
              queryString: [
                { name: 'api_key', value: qsSecret },
                { name: 'state', value: qsAws },
              ],
            },
            response: { status: 200, headers: [] },
          },
        ],
      },
    });
    const harQsRes = scanTextContent(harQs, { file: 'qs.har', isHar: true, fingerprintKey: 'fixed-fp-key' });
    assert.ok(
      harQsRes.findings.some(
        (f) => f.ruleId === 'CK_HAR_AUTH_HEADER' && f.sha256Prefix === hmacSha256Prefix12(qsSecret, 'fixed-fp-key')
      )
    );
    assert.ok(harQsRes.findings.some((f) => f.ruleId === 'CK_AWS_ACCESS_KEY' && f.sha256Prefix === sha256Prefix12(qsAws)));
    assert.equal(JSON.stringify(harQsRes.findings).includes(qsSecret), false);

    // 5. Directory nesting past MAX_DIR_DEPTH (32) sets truncatedByDepth and exits 2
    const deepRoot = path.join(fx.workspaceDir, 'deep_ck');
    let cur = deepRoot;
    fs.mkdirSync(cur);
    for (let i = 0; i < 36; i += 1) {
      cur = path.join(cur, `d${i}`);
      fs.mkdirSync(cur);
    }
    fs.writeFileSync(path.join(cur, '.env'), `AWS_ACCESS_KEY_ID=${qsAws}\n`);
    const deepScan = scanDirectory(deepRoot, { maxFiles: 100 });
    assert.equal(deepScan.truncated, true);
    assert.equal(deepScan.truncatedByDepth, true);
    assert.ok(deepScan.notices.some((n) => /maximum directory depth/i.test(n)));
    const deepAction = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'deep_ck' },
    });
    assert.equal(deepAction.exitCode, 2);
    assert.match(deepAction.stderr, /maximum safe scan depth/i);

    // 6. Strict decimal numeric validation & Pro policy-file type validation
    for (const badEnv of [
      { 'INPUT_ENTROPY-THRESHOLD': '4.5e0' },
      { 'INPUT_ENTROPY-THRESHOLD': '0x4' },
      { 'INPUT_MAX-FILES': '1e1' },
      { 'INPUT_MAX-FILES': '5.0' },
    ]) {
      const r = await runCordonKeyAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'clean/.env.example', ...badEnv },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for ${JSON.stringify(badEnv)}`);
    }

    for (const [label, pol] of [
      ['bad_rules.json', { ignoreRules: 'CK_AWS_ACCESS_KEY' }],
      ['bad_hex.json', { allowlistSha256Prefixes: ['not-a-hex-prefix'] }],
      ['bad_globs.json', { ignoreGlobs: [42] }],
    ]) {
      fs.writeFileSync(path.join(fx.workspaceDir, label), JSON.stringify(pol));
      const r = await runCordonKeyAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        publicKey: fx.publicKey,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          REVCLAVE_LICENSE_KEY: fx.licJson,
          INPUT_PATH: 'clean/.env.example',
          'INPUT_POLICY-FILE': label,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for policy ${label}`);
    }

    // 7. Symlinked GITHUB_OUTPUT / GITHUB_STEP_SUMMARY fail closed without creating outside files
    const outsideDir = path.join(fx.tmp, 'outside_env_ck');
    fs.mkdirSync(outsideDir);
    const outTarget = path.join(outsideDir, 'out.txt');
    const sumTarget = path.join(outsideDir, 'sum.md');
    const outLink = path.join(fx.tmp, 'ck_out_link.txt');
    const sumLink = path.join(fx.tmp, 'ck_sum_link.md');
    fs.symlinkSync(outTarget, outLink);
    fs.symlinkSync(sumTarget, sumLink);
    const symEnvRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: outLink,
        GITHUB_STEP_SUMMARY: sumLink,
        INPUT_PATH: 'clean/.env.example',
      },
    });
    assert.equal(symEnvRes.exitCode, 2);
    assert.equal(fs.existsSync(outTarget), false);
    assert.equal(fs.existsSync(sumTarget), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Scanner parity: invisible Unicode, 2-stage JSON/percent decoding, mixed-case AWS secret, whsec_, lookbehind, lastIndexOf @ URI, order-independent SAS, strict placeholder guard, and linear literal-\\n PEM', () => {
  const cgj = String.fromCharCode(0x034f);
  const mvs = String.fromCharCode(0x180e);
  const shy = String.fromCharCode(0x00ad);
  const rlo = String.fromCharCode(0x202e);

  // 1. Invisible Unicode (\u034F, \u180E, \u00AD, \p{Cf}) preserving original line and column
  const obfAws = ['AK', cgj, 'IA', mvs, 'IOSFODNN7EXAMPLE'].join('');
  const obfGh = ['gh', shy, 'p_', rlo, 'Z1y2X3w4V5u6T7s8R9q0P1o2N3m4L5k6J7h8'].join('');
  const invRes = scanTextContent(`ok=1\nKEY=${obfAws}\nTOK=${obfGh}\n`, { file: 'inv.env' });
  const invAwsF = invRes.findings.find((f) => f.ruleId === 'CK_AWS_ACCESS_KEY');
  const invGhF = invRes.findings.find((f) => f.ruleId === 'CK_GITHUB_TOKEN');
  assert.ok(invAwsF && invAwsF.line === 2 && invAwsF.column === 5);
  assert.ok(invGhF && invGhF.line === 3 && invGhF.column === 5);
  assert.ok(invRes.rawSecrets.has(obfAws) && invRes.rawSecrets.has(obfGh));
  assert.equal(JSON.stringify(invRes.findings).includes(obfAws), false);

  // 2. Bounded 2-stage JSON escape, double percent-encoding, UTF-8 percent-encoded zero-width, and mixed JSON+percent
  const skPrefix = ['sk_', 'live_'].join('');
  const rkPrefix = ['rk_', 'live_'].join('');
  const whPrefix = ['wh', 'sec_'].join('');
  const jsonEscSk = `\\u0073k_live_${'A'.repeat(24)}`;
  const dblPctGh = ['%2567h', 'p_', 'B'.repeat(32)].join('');
  const utf8ZwGh = ['gh', 'p_%E2%80%8B', 'C'.repeat(32)].join('');
  const jsonPctSk = `\\u0073k_live_%35${'1D'.repeat(12)}`;
  const decRes = scanTextContent(`${jsonEscSk}\n${dblPctGh}\n${utf8ZwGh}\n${jsonPctSk}\n`, { file: 'dec.txt' });
  assert.ok(decRes.findings.some((f) => f.ruleId === 'CK_STRIPE_KEY' && f.line === 1));
  assert.ok(decRes.findings.some((f) => f.ruleId === 'CK_GITHUB_TOKEN' && f.line === 2));
  assert.ok(decRes.findings.some((f) => f.ruleId === 'CK_GITHUB_TOKEN' && f.line === 3));
  assert.ok(decRes.findings.some((f) => f.ruleId === 'CK_STRIPE_KEY' && f.line === 4));
  assert.equal(JSON.stringify(decRes.findings).includes('A'.repeat(24)), false);
  assert.equal(JSON.stringify(decRes.findings).includes('B'.repeat(32)), false);

  // 3. Mixed-case aws_secret_access_key, whsec_, and lookbehind catching example_sk_live_ / dummy_rk_live_
  const awsSecVal = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY99887766ZZ';
  const whVal = `${whPrefix}AbCdEfGhIjKlMnOpQrStUvWx`;
  const exSk = `example_${skPrefix}${'E'.repeat(24)}`;
  const dmRk = `dummy_${rkPrefix}${'F'.repeat(24)}`;
  const tokRes = scanTextContent(
    `Aws_Secret_Access_Key: ${awsSecVal}\nHOOK=${whVal}\n${exSk}\n${dmRk}\n`,
    { file: 'vendors.yml', fingerprintKey: 'fixed-fp-key' }
  );
  assert.ok(
    tokRes.findings.some(
      (f) => f.ruleId === 'CK_KV_SECRET' && f.sha256Prefix === hmacSha256Prefix12(awsSecVal, 'fixed-fp-key')
    )
  );
  assert.ok(tokRes.findings.some((f) => f.ruleId === 'CK_STRIPE_KEY' && f.sha256Prefix === sha256Prefix12(whVal)));
  assert.ok(tokRes.findings.some((f) => f.ruleId === 'CK_STRIPE_KEY' && f.sha256Prefix === sha256Prefix12(`${skPrefix}${'E'.repeat(24)}`)));
  assert.ok(tokRes.findings.some((f) => f.ruleId === 'CK_STRIPE_KEY' && f.sha256Prefix === sha256Prefix12(`${rkPrefix}${'F'.repeat(24)}`)));

  // 4. lastIndexOf('@') URI parsing, order-independent Azure SAS (incl. uppercase SIG=), and strict placeholder exemptions
  const uriRes = scanTextContent('DATABASE_URL=postgres://svc:p@ss@word@db.internal:5432/prod\n', {
    file: 'db.env',
    fingerprintKey: 'fixed-fp-key',
  });
  assert.ok(
    uriRes.findings.some(
      (f) => f.ruleId === 'CK_URL_CREDENTIAL' && f.sha256Prefix === hmacSha256Prefix12('p@ss@word', 'fixed-fp-key')
    )
  );

  const sasRes = scanTextContent(
    'https://acct.blob.core.windows.net/c?sig=SasSigAlpha123456&sv=2022-11-02\n' +
    'https://acct.blob.core.windows.net/c?sv=2022-11-02&SIG=SasSigUpper987654\n',
    { file: 'sas.txt', fingerprintKey: 'fixed-fp-key' }
  );
  assert.ok(
    sasRes.findings.some(
      (f) => f.ruleId === 'CK_URL_CREDENTIAL' && f.sha256Prefix === hmacSha256Prefix12('SasSigAlpha123456', 'fixed-fp-key')
    )
  );
  assert.ok(
    sasRes.findings.some(
      (f) => f.ruleId === 'CK_URL_CREDENTIAL' && f.sha256Prefix === hmacSha256Prefix12('SasSigUpper987654', 'fixed-fp-key')
    )
  );

  const livePhRes = scanTextContent(
    `API_KEY=DUMMY_${skPrefix}${'G'.repeat(20)}\n` +
    'AWS_ID=FAKE_AKIAIOSFODNN71234567\n' +
    'DB1=postgres://svc:FAKE_PASS@db.internal/app\n' +
    'DB2=postgres://svc:EXAMPLE@db.internal/app\n',
    { file: 'ph.env' }
  );
  assert.ok(livePhRes.findings.some((f) => f.ruleId === 'CK_STRIPE_KEY' && f.line === 1));
  assert.ok(livePhRes.findings.some((f) => f.ruleId === 'CK_AWS_ACCESS_KEY' && f.line === 2));
  assert.ok(livePhRes.findings.some((f) => f.ruleId === 'CK_URL_CREDENTIAL' && f.line === 3));
  assert.ok(livePhRes.findings.some((f) => f.ruleId === 'CK_URL_CREDENTIAL' && f.line === 4));
  assert.equal(scrubSensitiveText(`DUMMY_${skPrefix}${'G'.repeat(20)}`).includes('G'.repeat(20)), false);

  // 5. Linear redactPemBlocks on 512 KiB inputs (incl. literal \n / \r\n)
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemEnd = ['-----', 'END ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const litPem = `${pemHdr}\\r\\nMIIEpAIBAAKCAQEASecretLitBody\\n${pemEnd}`;
  assert.equal(redactPemBlocks(litPem).includes('SecretLitBody'), false);
  const t0 = performance.now();
  const pem512k = redactPemBlocks(`${pemHdr}\\n${'A'.repeat(512 * 1024)}`);
  assert.ok(performance.now() - t0 < 250, '512 KiB literal-newline unclosed PEM must finish < 250ms');
  assert.equal(pem512k, '[REDACTED:PRIVATE_KEY]');

  // 6. safeJsonParse depth ceiling & null-prototype cloning
  assert.throws(() => safeJsonParse('['.repeat(40) + ']'.repeat(40)), (err) => err?.code === 'ERR_JSON_DEPTH');
  const cleanJson = safeJsonParse('{"ok":1,"__proto__":{"x":1},"constructor":{"prototype":{"y":2}}}');
  assert.equal(Object.getPrototypeOf(cleanJson), null);
  assert.equal(({}).x, undefined);
  assert.equal(({}).y, undefined);
});

test('Scanner hardening: BOM/NUL/ELOOP reads, traversal-scrubbed SARIF URIs, expanded OWASP CSV neutralization, MD \\u2028/\\u2029, ::add-mask:: control guard, and zero-echo JSON error scrubbing', async () => {
  const fx = buildFixtures();
  try {
    // 1. UTF-16LE/BE, UTF-32BE BOM, NUL past 8 KiB, invalid UTF-8, negative/NaN size, and symlink ELOOP
    const bom16Le = path.join(fx.workspaceDir, 'u16le.env');
    const bom16Be = path.join(fx.workspaceDir, 'u16be.env');
    const bom32Be = path.join(fx.workspaceDir, 'u32be.env');
    const lateNul = path.join(fx.workspaceDir, 'latenul.json');
    const badUtf8 = path.join(fx.workspaceDir, 'badutf8.txt');
    fs.writeFileSync(bom16Le, Buffer.from([0xff, 0xfe, 0x41, 0x00]));
    fs.writeFileSync(bom16Be, Buffer.from([0xfe, 0xff, 0x00, 0x41]));
    fs.writeFileSync(bom32Be, Buffer.from([0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x41]));
    const bufLate = Buffer.alloc(12000, 0x41);
    bufLate[11000] = 0x00;
    fs.writeFileSync(lateNul, bufLate);
    fs.writeFileSync(badUtf8, Buffer.from([0xc3, 0x28]));

    for (const f of [bom16Le, bom16Be, bom32Be, lateNul, badUtf8]) {
      const r = scanSingleFile(f, path.basename(f), fs.statSync(f).size);
      assert.equal(r.ok, true);
      assert.equal(r.skipped, true, `Expected binary/non-UTF-8 skip for ${path.basename(f)}`);
    }
    assert.equal(scanSingleFile(bom16Le, 'u16le.env', -1).exitCode, 2);
    assert.equal(scanSingleFile(bom16Le, 'u16le.env', Number.NaN).exitCode, 2);

    const symTarget = path.join(fx.workspaceDir, 'clean/.env.example');
    const symPath = path.join(fx.workspaceDir, 'sym_read.env');
    fs.symlinkSync(symTarget, symPath);
    const symRes = readBoundedTextFileSync(symPath, 4096);
    assert.equal(symRes.ok, false);
    assert.match(symRes.error, /symbolic link/i);
    assert.equal(symRes.error.includes(fx.workspaceDir), false);

    // 2. Traversal-scrubbed SARIF URIs (percent-encoded, file://, invisible Unicode ..)
    const tok = ['gh', 'p_', 'S'.repeat(32)].join('');
    const scrubbedUri = sanitizeSarifUri(`file://C:%5c.%5c.%2e%2f.${String.fromCharCode(0x200b)}.%2f${tok}/app.env`);
    assert.equal(scrubbedUri.includes('..'), false);
    assert.equal(scrubbedUri.includes('file:'), false);
    assert.equal(scrubbedUri.includes(tok), false);
    assert.equal(scrubbedUri, '[REDACTED:SECRET]/app.env');

    // 3. Expanded OWASP CSV formula neutralization & MD \u2028/\u2029 normalization
    for (const prefix of ['\u2212', '\uFE62', '\uFE63', '\uFE66', '\uFE6B', '\uFF1D', '\uFF0B', '\u00AD', '\u034F', '\u180E', '\u200B', '  ']) {
      const sample = `${prefix}=SUM(1,2)`;
      assert.equal(OWASP_FORMULA_RE.test(sample), true, `OWASP_FORMULA_RE missed prefix U+${prefix.codePointAt(0).toString(16)}`);
      assert.ok(escapeCsvCell(sample).startsWith('"\''), `escapeCsvCell failed to neutralize prefix U+${prefix.codePointAt(0).toString(16)}`);
    }
    const ls = String.fromCharCode(0x2028);
    const ps = String.fromCharCode(0x2029);
    const mdNorm = escapeHtmlMarkdown(`a${ls}b${ps}c${String.fromCharCode(0x0085)}d`);
    assert.equal(mdNorm, 'a b cd');
    assert.equal(escapeCsvCell(`x${ls}y${ps}z`), 'x y z');

    // 4. ::add-mask:: rejects control chars/\u2028/\u2029 AND malformed policy JSON error scrubs secrets
    const badCtrlSecret = `tok_${String.fromCharCode(0x2028)}ctrl_secret_99`;
    const leakInPol = ['sk_', 'live_', 'PolErrLeakToken1234567890'].join('');
    const badPol = path.join(fx.workspaceDir, 'bad_pol_err.json');
    fs.writeFileSync(badPol, `{bad ${leakInPol}`);
    const errRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_GITHUB-TOKEN': badCtrlSecret,
        INPUT_PATH: 'clean/.env.example',
        'INPUT_POLICY-FILE': 'bad_pol_err.json',
      },
    });
    assert.equal(errRes.exitCode, 2);
    assert.equal(errRes.stdout.includes(`::add-mask::${badCtrlSecret}`), false);
    assert.equal(errRes.stderr.includes(leakInPol), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Regression hardening: strict ISO-8601 license dates & invalid clock fail-closed, bounded PR comment JSON reads & body cancel, and filler-smuggling OWASP formula neutralization', async () => {
  const fx = buildFixtures();
  try {
    const validNow = new Date('2026-12-25T12:00:00Z');

    // 1. verifyOfflineLicense rejects rolled-over dates, invalid offsets, non-ISO timestamps, and invalid clock
    for (const [label, issuedAt, expiresAt] of [
      ['rolled-over Feb 31', '2026-12-01T00:00:00Z', '2027-02-31T00:00:00Z'],
      ['invalid tz hour', '2026-12-01T00:00:00+25:00', '2027-12-01T00:00:00Z'],
      ['invalid tz min', '2026-12-01T00:00:00-00:60', '2027-12-01T00:00:00Z'],
      ['date-only non-UTC', '2026-12-01', '2027-12-01T00:00:00Z'],
      ['sloppy text date', 'Dec 1, 2026', '2027-12-01T00:00:00Z'],
    ]) {
      const badRes = verifyOfflineLicense(
        { ...fx.teamLic, issuedAt, expiresAt },
        { publicKey: fx.publicKey, nowDate: validNow }
      );
      assert.equal(badRes.valid, false, `Expected invalid for ${label}`);
      assert.equal(badRes.status, 'INVALID_DATES', `Expected INVALID_DATES for ${label}, got ${badRes.status}`);
    }

    const expiredLic = signOfflineLicense(
      {
        licenseId: 'lic_ck_expired_001',
        plan: 'team',
        org: 'Acme Expired Corp',
        seats: 5,
        issuedAt: '2025-01-01T00:00:00Z',
        expiresAt: '2025-02-01T00:00:00Z',
        graceDays: 0,
        keyId: 'ck-ed25519-test-v1',
      },
      fx.privateKey
    );
    const badClockRes = verifyOfflineLicense(expiredLic, {
      publicKey: fx.publicKey,
      nowDate: new Date(Number.NaN),
    });
    assert.equal(badClockRes.valid, false, 'Invalid nowDate must fail closed on expired license');
    assert.equal(badClockRes.status, 'INVALID_CLOCK');

    // Valid ISO-8601 timestamp with timezone offset must still pass
    const tzLic = signOfflineLicense(
      {
        licenseId: 'lic_ck_tz_001',
        plan: 'team',
        org: 'Acme TZ Corp',
        seats: 5,
        issuedAt: '2026-12-01T07:00:00+07:00',
        expiresAt: '2027-12-01T00:00:00.000Z',
        graceDays: 14,
        keyId: 'ck-ed25519-test-v1',
      },
      fx.privateKey
    );
    assert.equal(verifyOfflineLicense(tzLic, { publicKey: fx.publicKey, nowDate: validNow }).valid, true);

    // 2. upsertPrComment enforces response byte cap (Content-Length & streamed) and cancels POST body
    const evFile = path.join(fx.tmp, 'pr_bounded.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 42 } }));
    const prTok = ['tok', '_pr_bound_', '12345678'].join('');
    const baseEnv = {
      GITHUB_WORKSPACE: fx.workspaceDir,
      GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
      GITHUB_EVENT_PATH: evFile,
      'INPUT_GITHUB-TOKEN': prTok,
      'INPUT_POST-PR-COMMENT': 'true',
      INPUT_PATH: 'clean',
    };

    let clCanceled = false;
    let clPostCalled = false;
    const clRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: baseEnv,
      fetchImpl: async (_url, init) => {
        if (init.method === 'GET') {
          return {
            status: 200,
            headers: new Headers({ 'content-length': String(5 * 1024 * 1024) }),
            body: {
              cancel: async () => {
                clCanceled = true;
              },
            },
            json: async () => [],
          };
        }
        clPostCalled = true;
        return { status: 201, headers: new Headers() };
      },
    });
    assert.equal(clRes.exitCode, 0);
    assert.equal(clCanceled, true, 'Oversized Content-Length comment list body must be canceled');
    assert.equal(clPostCalled, false, 'Oversized Content-Length comment list must abort before POST');
    assert.match(clRes.stdout, /PR comment upsert failed:.*exceeds/i);

    let streamCanceled = false;
    let streamPostCalled = false;
    const chunk = new Uint8Array(512 * 1024).fill(0x20);
    let sentChunks = 0;
    const overflowRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: baseEnv,
      fetchImpl: async (_url, init) => {
        if (init.method === 'GET') {
          return {
            status: 200,
            headers: new Headers(),
            body: new ReadableStream({
              pull(controller) {
                if (sentChunks >= 6) {
                  controller.close();
                  return;
                }
                sentChunks += 1;
                controller.enqueue(chunk);
              },
              cancel() {
                streamCanceled = true;
              },
            }),
          };
        }
        streamPostCalled = true;
        return { status: 201, headers: new Headers() };
      },
    });
    assert.equal(overflowRes.exitCode, 0);
    assert.equal(streamCanceled, true, 'Oversized streamed comment list reader must be canceled');
    assert.equal(streamPostCalled, false, 'Oversized streamed comment list must abort before POST');
    assert.match(overflowRes.stdout, /PR comment upsert failed:.*exceeds/i);

    let postBodyCanceled = false;
    const okPostRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: baseEnv,
      fetchImpl: async (_url, init) => {
        if (init.method === 'GET') {
          return new Response('[]', {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return {
          status: 201,
          headers: new Headers(),
          body: {
            cancel: async () => {
              postBodyCanceled = true;
            },
          },
        };
      },
    });
    assert.equal(okPostRes.exitCode, 0);
    assert.equal(postBodyCanceled, true, 'POST/PATCH response body must be canceled after success');

    // 3. OWASP_FORMULA_RE & escapeCsvCell neutralize Hangul/Braille/halfwidth filler smuggling
    for (const filler of ['\u115F', '\u1160', '\u2800', '\u3164', '\uFFA0']) {
      const sample = `${filler}=CMD|' /C calc'!A0`;
      assert.equal(OWASP_FORMULA_RE.test(sample), true, `OWASP_FORMULA_RE missed U+${filler.codePointAt(0).toString(16)}`);
      assert.ok(escapeCsvCell(sample).startsWith("'"), `escapeCsvCell missed U+${filler.codePointAt(0).toString(16)}`);
    }
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Bounded JWT, linear config-line, ephemeral PII HMAC, SAS delimiter normalization, binary single-file count, and IPv6 SSRF guard', async () => {
  const fx = buildFixtures();
  try {
    const tJwt = performance.now();
    const jwtRes = scanTextContent('-eyJ'.repeat(65536), { file: 'adv.txt', scanPii: false });
    assert.equal(jwtRes.findings.length, 0);
    assert.equal(performance.now() - tJwt < 250, true, '256 KiB JWT scan must finish < 250ms');

    const tKv = performance.now();
    scanTextContent('password=x' + ' '.repeat(8180), { file: 'spaces.env', scanPii: false });
    assert.equal(performance.now() - tKv < 50, true, '8,180-space config line must finish < 50ms');

    const ssn = ['123', '45', '6789'].join('-');
    const r1 = scanTextContent(`SSN=${ssn}\n`, { file: 'pii.env', scanPii: true });
    const r2 = scanTextContent(`SSN=${ssn}\n`, { file: 'pii.env', scanPii: true });
    const f1 = r1.findings.find((f) => f.ruleId === 'CK_PII_SSN');
    const f2 = r2.findings.find((f) => f.ruleId === 'CK_PII_SSN');
    assert.ok(f1 && f2);
    assert.notEqual(f1.sha256Prefix, sha256Prefix12(ssn));
    assert.notEqual(f1.sha256Prefix, f2.sha256Prefix);
    assert.ok(f1.message.includes(`(hmac-sha256:${f1.sha256Prefix})`));

    const rSalted = scanTextContent(`SSN=${ssn}\n`, { file: 'pii.env', scanPii: true, piiSalt: 'fixed-salt' });
    assert.equal(rSalted.findings.find((f) => f.ruleId === 'CK_PII_SSN').sha256Prefix, hmacSha256Prefix12(ssn, 'fixed-salt'));
    const piiSerialized =
      JSON.stringify(r1) +
      formatSarif(r1) +
      formatJunitXml({ ...r1, blockingFindings: r1.findings, scannedList: [{ file: 'pii.env' }], failSeverity: 'high', evaluatedAt: '2026-12-28T00:00:00Z' }) +
      buildSafeMarkdownReport({ ...r1, passed: false, blockingFindings: r1.findings, waivedCount: 0, failSeverity: 'high', scanPii: true, entropyThreshold: 4.5, scannedFiles: 1 });
    assert.equal(piiSerialized.includes(ssn), false);

    const leakVar = 'MySecretVar9988';
    const varRes = scanTextContent(`${leakVar}_PASS=${leakVar}\n`, { file: 'var.env', scanPii: false });
    assert.equal(JSON.stringify(varRes.findings).includes(leakVar), false);

    const expectedSas = hmacSha256Prefix12('SasSigAlpha123456', 'fixed-fp-key');
    for (const url of [
      'https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=SasSigAlpha123456',
      'https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=SasSigAlpha123456.',
      'https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=SasSigAlpha123456,',
      '[doc](https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=SasSigAlpha123456).',
    ]) {
      const sRes = scanTextContent(url, { file: 'sas.md', scanPii: false, fingerprintKey: 'fixed-fp-key' });
      assert.ok(sRes.findings.some((f) => f.ruleId === 'CK_URL_CREDENTIAL' && f.sha256Prefix === expectedSas), `SAS mismatch for ${url}`);
    }

    const binPath = path.join(fx.workspaceDir, 'bin_nul.txt');
    const u16Path = path.join(fx.workspaceDir, 'u16_bom.txt');
    fs.writeFileSync(binPath, Buffer.from([0x61, 0x00, 0x62]));
    fs.writeFileSync(u16Path, Buffer.from([0xff, 0xfe, 0x61, 0x00]));
    for (const p of [binPath, u16Path]) {
      const binOut = await runCordonKeyAction({
        cwd: fx.workspaceDir,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          INPUT_PATH: path.basename(p),
          INPUT_MODE: 'single',
        },
      });
      assert.equal(binOut.exitCode, 0);
      assert.equal(binOut.outputs['scanned-files'], '0');
    }

    assert.equal(validateGithubApiUrl('https://[::127.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[::169.254.169.254]').ok, false);
    assert.equal(validateGithubApiUrl('https://[100::1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[2001:db8::1]').ok, false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('terminal formatting neutralizes workflow commands, Pro tier fails closed on truncation, JWT prefix scan is linear, and weak/HAR/URL fingerprints use keyed HMAC by default', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T12:00:00Z');
  try {
    // 1. Workflow command injection neutralization in formatTerminal
    const injectedPath = 'a\n::stop-commands::x\n.env';
    const term = formatTerminal({
      passed: false,
      failSeverity: 'high',
      scanPii: true,
      entropyThreshold: 4.5,
      scannedFiles: 1,
      blockingFindings: [{}],
      waivedCount: 0,
      licenseBanner: 'Team\r\n::error::injected\u2028org',
      findings: [
        {
          severity: 'high',
          ruleId: 'CK_KV_SECRET',
          file: injectedPath,
          line: 1,
          column: 1,
          redactedPreview: '[REDACTED_CONFIG_SECRET]',
          sha256Prefix: 'abcdef012345',
          message: 'Hardcoded credential assignment detected (hmac-sha256:abcdef012345).',
        },
      ],
    });
    assert.equal(term.includes('a\n::stop-commands::'), false, 'Raw newline inside path must be stripped');
    assert.equal(
      term.split('\n').some((ln) => ln.startsWith('::stop-commands::') || ln.startsWith('::error::')),
      false,
      'Workflow commands must never appear at the start of any terminal line'
    );
    assert.equal(term.includes('\u2028'), false, 'Unicode line separator must be stripped from terminal output');

    // 2. Pro tier fails closed (exit 2) on truncatedByFiles unless caller explicitly sets partial max-files < tierCap
    const proCapDir = path.join(fx.workspaceDir, 'pro_cap_2501');
    fs.mkdirSync(proCapDir);
    for (let i = 1; i <= 2501; i += 1) {
      fs.writeFileSync(path.join(proCapDir, `c_${i}.env`), 'APP_ENV=prod\n');
    }
    const proTruncDefault = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'pro_cap_2501',
      },
    });
    assert.equal(proTruncDefault.exitCode, 2, 'Pro scan hitting tierCap without partial max-files must exit 2');
    assert.match(proTruncDefault.stderr, /incomplete/i);

    const proTruncEqualCap = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'pro_cap_2501',
        'INPUT_MAX-FILES': '2500',
      },
    });
    assert.equal(proTruncEqualCap.exitCode, 2, 'Pro scan with max-files == tierCap that truncates must exit 2');

    const proPartialOptIn = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'pro_cap_2501',
        'INPUT_MAX-FILES': '5',
      },
    });
    assert.equal(proPartialOptIn.exitCode, 0, proPartialOptIn.stderr || proPartialOptIn.stdout);

    const proClean = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'clean',
      },
    });
    assert.equal(proClean.exitCode, 0, proClean.stderr || proClean.stdout);

    // 3. Linear-time JWT prefix check in placeholder guard (no O(n * 4096) backtracking)
    const repeatJwtFlood = 'eyJ' + 'A'.repeat(20) + 'eyJ'.repeat(20000);
    const tJwtPrefix = performance.now();
    const floodRes = scanTextContent(`API_TOKEN=${repeatJwtFlood}\n`, { file: 'flood.env', scanPii: false });
    assert.ok(performance.now() - tJwtPrefix < 150, 'Repeated eyJ prefix flood must finish < 150ms');
    assert.equal(floodRes.findings.length >= 1, true);

    // 4. Default ephemeral HMAC-SHA256 fingerprinting for CK_KV_SECRET, CK_HAR_AUTH_HEADER, and CK_URL_CREDENTIAL
    const kv1 = scanTextContent('password=weakpass\n', { file: 'w.env', scanPii: false }).findings[0];
    const kv2 = scanTextContent('password=weakpass\n', { file: 'w.env', scanPii: false }).findings[0];
    assert.notEqual(kv1.sha256Prefix, sha256Prefix12('weakpass'));
    assert.notEqual(kv1.sha256Prefix, kv2.sha256Prefix);
    assert.ok(kv1.message.includes(`(hmac-sha256:${kv1.sha256Prefix})`));

    const harSample = JSON.stringify({
      log: {
        version: '1.2',
        entries: [{ request: { headers: [{ name: 'Authorization', value: 'Bearer weak_har_tok' }] }, response: { headers: [] } }],
      },
    });
    const har1 = scanTextContent(harSample, { file: 'h.har', isHar: true, scanPii: false }).findings[0];
    const har2 = scanTextContent(harSample, { file: 'h.har', isHar: true, scanPii: false }).findings[0];
    assert.notEqual(har1.sha256Prefix, sha256Prefix12('Bearer weak_har_tok'));
    assert.notEqual(har1.sha256Prefix, har2.sha256Prefix);
    assert.ok(har1.message.includes(`(hmac-sha256:${har1.sha256Prefix})`));

    const url1 = scanTextContent('https://example.org/cb?token=weak_qs_tok\n', { file: 'u.txt', scanPii: false }).findings[0];
    const url2 = scanTextContent('https://example.org/cb?token=weak_qs_tok\n', { file: 'u.txt', scanPii: false }).findings[0];
    assert.notEqual(url1.sha256Prefix, sha256Prefix12('weak_qs_tok'));
    assert.notEqual(url1.sha256Prefix, url2.sha256Prefix);
    assert.ok(url1.message.includes(`(hmac-sha256:${url1.sha256Prefix})`));

    const kvFixed = scanTextContent('password=weakpass\n', {
      file: 'w.env',
      scanPii: false,
      fingerprintKey: 'fixed-fp-key',
    }).findings[0];
    assert.equal(kvFixed.sha256Prefix, hmacSha256Prefix12('weakpass', 'fixed-fp-key'));

    // 5. CORDONKEY_FINGERPRINT_KEY env var is masked via ::add-mask::, never echoed, and enables keyed org waivers
    const fpEnvKey = 'org-hmac-canary-key-98765';
    const kvWaiveFile = path.join(fx.workspaceDir, 'kv_waive.env');
    fs.writeFileSync(kvWaiveFile, 'password=weakpass\n');
    const kvPolicyPath = path.join(fx.workspaceDir, 'kv_policy.json');
    fs.writeFileSync(
      kvPolicyPath,
      JSON.stringify({ allowlistSha256Prefixes: [hmacSha256Prefix12('weakpass', fpEnvKey)] })
    );
    const kvWaiveRes = await runCordonKeyAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        CORDONKEY_FINGERPRINT_KEY: fpEnvKey,
        INPUT_PATH: 'kv_waive.env',
        'INPUT_POLICY-FILE': 'kv_policy.json',
      },
    });
    assert.equal(kvWaiveRes.exitCode, 0, kvWaiveRes.stderr || kvWaiveRes.stdout);
    assert.equal(kvWaiveRes.outputs['waived-count'], '1');
    assert.equal(kvWaiveRes.outputs['finding-count'], '0');
    assert.ok(kvWaiveRes.stdout.includes(`::add-mask::${fpEnvKey}`), 'CORDONKEY_FINGERPRINT_KEY must be masked');
    const nonMaskOut = kvWaiveRes.stdout
      .split('\n')
      .filter((ln) => !ln.startsWith('::add-mask::'))
      .join('\n');
    assert.equal(nonMaskOut.includes(fpEnvKey), false, 'CORDONKEY_FINGERPRINT_KEY must not leak in stdout');
    assert.equal(kvWaiveRes.stderr.includes(fpEnvKey), false, 'CORDONKEY_FINGERPRINT_KEY must not leak in stderr');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});
