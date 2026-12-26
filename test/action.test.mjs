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
  computeShannonEntropy,
  isLuhnValid,
  safeJsonParse,
  scanTextContent,
  sha256Prefix12,
} from '../lib/dlp_engine.mjs';
import { formatJunitXml, formatSarif } from '../lib/ci_formatters.mjs';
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
    assert.equal(kvFinding.sha256Prefix, sha256Prefix12(fx.secrets.kvPass));
    const sameKvRes = scanTextContent('password=password\n', { file: 'same.env' });
    assert.equal(sameKvRes.findings[0].column, 10);
    assert.equal(sameKvRes.findings[0].sha256Prefix, sha256Prefix12('password'));

    // Verify minified single-line Jira JSON export & HAR postData.params + escaped postData.text
    const minifiedJira = '{"issues":[{"key":"SEC-1","fields":{"api_key":"JiraMinifiedExportSecret9988"}}]}';
    const jiraRes = scanTextContent(minifiedJira, { file: 'jira-export.json' });
    assert.equal(jiraRes.findings.length, 1);
    assert.equal(jiraRes.findings[0].ruleId, 'CK_KV_SECRET');
    assert.equal(jiraRes.findings[0].sha256Prefix, sha256Prefix12('JiraMinifiedExportSecret9988'));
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
    const harPostRes = scanTextContent(harPostRaw, { file: 'post.har', isHar: true });
    const harHashes = new Set(harPostRes.findings.map((f) => f.sha256Prefix));
    assert.ok(harHashes.has(sha256Prefix12('HarFormParamSecret9911')));
    assert.ok(harHashes.has(sha256Prefix12('HarUnescapedBodySecret7722')));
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
