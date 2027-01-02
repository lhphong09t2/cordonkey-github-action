# RevClamp CordonKey CI Gate (GitHub Action)

Zero-egress, zero-echo GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for linear-time secret, PII, `.env`, config, and HAR/Jira/Confluence export DLP scanning in CI/CD.

- **Strict Zero-Echo DLP Output:** Never prints raw matched secrets, private keys, payment cards, or SSNs to stdout, stderr, SARIF, JUnit XML, JSON, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, or PR comments. All string fields are scrubbed before XML/JSON/SARIF/Markdown serialization, emitting only redacted previews (`[REDACTED_AWS_KEY]`, `[REDACTED_AUTH_HEADER]`, `[REDACTED_CARD]`) plus a deterministic 12-hex keyed HMAC-SHA256 / SHA-256 prefix for triage and waivers.
- **Zero Outbound Network Egress by Default:** `post-pr-comment` defaults to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto` (`0` bytes outbound traffic).
- **Strictly Linear `O(n)` Detectors:** 15 built-in secret, HAR 1.2, high-entropy, and Luhn/SSN/email PII detectors (including password-only `redis://:pass@host` URIs, PuTTY `.ppk`, and custom Pro regex rules) engineered without quadratic backtracking, short-circuiting truncated PEM blocks and matching bounded JWTs.
- **Defense-in-Depth Hardening:** Pure `node20` (no `bash` or `child_process`), immediate `::add-mask::` for runner secrets and fingerprint salts, `lstatSync` + `O_NOFOLLOW` + `fstatSync().isFile()` containment, Unicode BiDi override stripping, SSRF/private-IP/redirect protection on opt-in PR comments, HTML/Markdown escaping, and hard UTF-8 caps (`<= 1 MiB` summary, `<= 64 KiB` PR comment).

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Unlimited single-file scanning (`<= 5 MiB`), `<= 25`-file Free directory evaluation (`demo-eval`), all 15 zero-echo secret/HAR/PII detectors, SARIF v2.1.0, JUnit XML 1.0, JSON output, and HTML-escaped Job Summary |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CordonKey CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAVE_LICENSE_KEY` / `license-file`), `0` bytes outbound license telemetry, up to `2,500` files per run (up to 100 seats), org waiver/allowlist `policy-file`, HAR/Jira/Confluence export deep-scan |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CordonKey CLI Pro multi-repo org air-gapped Ed25519 `.lic` inside this GitHub Action, `0` bytes outbound license telemetry, up to `5,000` files per run (up to 1,000 seats), self-hosted VPC runner support |

Note: **Team Monthly (`$39/mo`)** 7-day Polar online cache leases (`cordonkey-polar-cache.json`) are CLI-only and do not unlock GitHub Action Pro offline mode. View plans, procurement docs, and offline `.lic` licensing at [cordonkey-cli.revclamp.com](https://cordonkey-cli.revclamp.com/#pricing).

### Activating a Polar.sh Annual/Enterprise Key into an Offline `.lic`

GitHub Action Pro verifies an air-gapped Ed25519 `.lic` JSON file offline (raw Polar.sh keys are rejected with activation guidance). Mint your `.lic` once using `@revclamp/cordonkey-pro` CLI on a developer workstation:

```bash
CORDONKEY_POLAR_KEY="<YOUR_POLAR_KEY>" cordonkey-pro license activate --out cordonkey.lic
```

Store the resulting `cordonkey.lic` JSON contents in a GitHub Actions secret (`REVCLAVE_LICENSE_KEY`, passed via `env:` or `with.license-key`), or mount the `.lic` file inside `GITHUB_WORKSPACE` or `RUNNER_TEMP` and pass `with.license-file`.

## Security Warning: Never Use `pull_request_target` With Fork Checkout

> **SECURITY WARNING:** Do **NOT** trigger this Action on `pull_request_target` while checking out an untrusted fork pull request head ref (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`). `pull_request_target` executes in the base repository context with elevated write tokens and access to repository secrets (such as `REVCLAVE_LICENSE_KEY`). Always use `on: pull_request` with least-privilege permissions (`contents: read`, `security-events: write`). See [`SECURITY.md`](./SECURITY.md) for the complete hardening guide.

## Workflow Examples

### 1. Free MIT Secret & PII Gate (`$0`, Zero Egress)

```yaml
name: CordonKey Secret & PII Gate
on:
  pull_request:

permissions:
  contents: read

jobs:
  cordonkey-free:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan changed config and HAR files (zero-echo)
        uses: lhphong09t2/cordonkey-github-action@v1
        with:
          path: ./config
          fail-severity: high
          scan-pii: 'true'
```

### 2. GitHub Code Scanning SARIF Upload (`github/codeql-action/upload-sarif`)

```yaml
name: CordonKey Code Scanning (SARIF)
on:
  pull_request:
  schedule:
    - cron: '0 6 * * *'

permissions:
  contents: read
  security-events: write

jobs:
  cordonkey-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run zero-echo DLP scan and export SARIF v2.1.0
        uses: lhphong09t2/cordonkey-github-action@v1
        with:
          path: ./exports
          sarif-file: cordonkey-results.sarif
          junit-file: cordonkey-junit.xml
          json-file: cordonkey-report.json
          fail-severity: high

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cordonkey-results.sarif
          category: revclamp-cordonkey-dlp
```

### 3. Air-Gapped / Pro Fleet + Org SHA-256 Waiver Policy (`REVCLAVE_LICENSE_KEY`)

```yaml
name: CordonKey Pro Air-Gapped Repo DLP Gate
on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  cordonkey-pro:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run air-gapped Pro DLP scan with SHA-256 waiver policy
        env:
          REVCLAVE_LICENSE_KEY: ${{ secrets.REVCLAVE_LICENSE_KEY }}
          CORDONKEY_FINGERPRINT_SALT: ${{ secrets.CORDONKEY_FINGERPRINT_SALT }}
        uses: lhphong09t2/cordonkey-github-action@v1
        with:
          path: .
          policy-file: .github/cordonkey-policy.json
          fail-severity: high
          sarif-file: cordonkey-pro.sarif
```

## Inputs Reference

| Input | Required | Default | Description |
|---|---|---|---|
| `path` | Yes | `(none)` | Single file (Free Core, `<= 5 MiB`) or directory path (`<= 25` files Free eval; up to `5,000` files with Pro offline `.lic`). |
| `mode` | No | `auto` | Execution mode: `auto`, `single`, or `scan`. |
| `glob` | No | `(empty)` | Optional comma-separated glob filter for directory scans (for example `**/*.env,**/*.har,**/*.json,!**/package-lock.json`). Supports zero-or-more `**/` matching and `!` exclusions. |
| `max-files` | No | `(empty)` | Maximum files scanned (`1..5000`). Defaults to `25` in Free eval, `2500` for Team Pro, and `5000` for Enterprise Pro. Explicit values above active tier cap fail closed (exit `2`). |
| `scan-pii` | No | `true` | Enable Luhn-validated payment card and SSN PII detectors (`true` or `false`). |
| `scan-emails` | No | `false` | Enable optional email address PII detector (`true` or `false`). Operates independently of `scan-pii`. |
| `entropy-threshold` | No | `4.5` | Minimum Shannon entropy bits/char for assigned high-entropy secrets (`3.5..6.0`). |
| `fail-severity` | No | `high` | Minimum finding severity that fails CI: `critical`, `high`, `medium`, or `low`. |
| `policy-file` | No | `(empty)` | Optional Pro org allowlist/waiver JSON policy file (requires Team Annual or Enterprise Annual offline `.lic`). |
| `sarif-file` | No | `(empty)` | Optional output path for zero-echo SARIF v2.1.0 JSON (GitHub Code Scanning). |
| `junit-file` | No | `(empty)` | Optional output path for strict XML 1.0 zero-echo JUnit report. |
| `json-file` | No | `(empty)` | Optional output path for zero-echo JSON gate report. |
| `write-summary` | No | `true` | Write HTML-escaped zero-echo Markdown report to `GITHUB_STEP_SUMMARY` (`<= 1 MiB` cap). |
| `fail-on-finding` | No | `true` | Exit non-zero when blocking findings meet `fail-severity` (`true` or `false`). |
| `license-key` | No | `(empty)` | Optional offline Ed25519 `.lic` JSON secret for Team Annual (`$399/yr`) or Enterprise Annual (`$999/yr`), or pass via `REVCLAVE_LICENSE_KEY` (masked immediately via `::add-mask::`). |
| `license-file` | No | `(empty)` | Optional path to offline Ed25519 `.lic` file inside `GITHUB_WORKSPACE` or `RUNNER_TEMP` (Team Annual or Enterprise Annual only). |
| `post-pr-comment` | No | `false` | Opt-in sticky zero-echo PR summary comment (`<= 64 KiB`). Default `false` guarantees `0` bytes outbound network egress. |
| `github-token` | No | `(empty)` | GitHub token used ONLY when `post-pr-comment` is `'true'` (masked immediately via `::add-mask::`). |

## Outputs Reference

| Output | Description |
|---|---|
| `passed` | `'true'` when zero blocking secret or PII findings were detected; otherwise `'false'`. |
| `exit-code` | Deterministic gate exit code: `'0'` (PASS or advisory mode when `fail-on-finding` is `'false'`), `'1'` (FINDINGS DETECTED), or `'2'` (SECURITY/INPUT/LICENSE ERROR). |
| `mode` | Resolved execution mode (`single` or `scan`). |
| `tier` | Active execution tier (`free`, `demo-eval`, `team`, or `enterprise`). |
| `scanned-files` | Number of non-skipped text/config/HAR files actually scanned (excludes skipped binary, empty, and oversized files). |
| `finding-count` | Total secret and PII findings detected (after any Pro policy waivers). |
| `blocking-count` | Count of findings meeting or exceeding `fail-severity`. |
| `waived-count` | Count of findings waived by Pro org policy allowlist/waivers. |
| `sarif-file` | Written SARIF v2.1.0 file path, if requested. |
| `junit-file` | Written JUnit XML file path, if requested. |
| `json-file` | Written JSON report file path, if requested. |

## Supported File Scope, `glob`, and Oversized Files

- **Default Directory Scan Scope:** Scans common secret-bearing config, key, export, and source files including `.env*`, `.json`, `.har`, `.yaml`/`.yml`, `.xml`, `.toml`, `.ini`, `.conf`/`.cfg`/`.cnf`/`.properties`, `.tf`/`.tfvars`/`.hcl`, `.pem`, `.key`, `.ppk`, `.js`/`.mjs`/`.cjs`/`.ts`/`.tsx`/`.jsx`, `.py`, `.go`, `.java`, `.rb`, `.php`, `.cs`, `.rs`, `.kt`/`.kts`, `.swift`, `.scala`, `.sh`/`.bash`/`.zsh`/`.ps1`, `.gradle`, `.sql`, `.csv`, `.txt`/`.log`/`.md`, and sensitive dot/extensionless files (`Dockerfile`, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.htpasswd`, `.dockercfg`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `credentials`, `kubeconfig`). `.git`, `node_modules`, `.hg`, and `.svn` are skipped automatically.
- **Explicit `glob` Behavior:** When `glob` is set, `**/` matches zero or more directory segments (so `**/*.env` matches both root `.env` and `sub/.env`). Any non-binary UTF-8 regular file matching an explicit `glob` is scanned regardless of extension, while binary/NUL-byte files are skipped safely with a notice. Comma-separated `!pattern` exclusions (for example `**/*.json,!**/package-lock.json`) are supported.
- **Oversized Files (`> 5 MiB`):** In single-file mode, targeting a file `> 5 MiB` fails closed (exit `2`). In directory scans, non-ignored files `> 5 MiB` (such as large lockfiles or bundles) are skipped with a `::warning::` annotation and notice while scanning continues and SARIF/JUnit/JSON outputs are preserved for all remaining files. Exclude intentionally large files via `!pattern` in `glob` or Pro `policy-file` `ignoreGlobs` (applied before file-cap counting and reading).

## Deterministic Fingerprints & Salt Configuration

By default, keyed HMAC-SHA256 fingerprints (`CK_KV_SECRET`, `CK_URL_CREDENTIAL`, `CK_HAR_AUTH_HEADER`, `CK_PII_*`, and custom Pro rules) use the deterministic zero-write domain key `revclamp-cordonkey-fingerprint-v1` (identical to CordonKey CLI Pro) so `sha256Prefix`, SARIF `partialFingerprints.cordonkeyV1`, and Pro policy waivers remain stable across consecutive CI runs.

For organization-private HMAC fingerprints, set either `CORDONKEY_FINGERPRINT_SALT` (shared with CordonKey CLI Pro) or `CORDONKEY_FINGERPRINT_KEY` via GitHub Actions Secrets. Both environment variables are immediately masked with `::add-mask::` and scrubbed from every output surface.

## Pro `policy-file` JSON Schema

Pro `policy-file` accepts both Action-native keys and shared CordonKey CLI Pro `.cordonkey-policy.json` keys. Unknown top-level keys fail closed with exit `2` so schema typos never silently result in `waived-count=0`.

```json
{
  "allowlistSha256Prefixes": ["a1b2c3d4e5f6"],
  "ignoreRules": ["CK_HIGH_ENTROPY_SECRET"],
  "disabledRules": ["CK_PII_EMAIL"],
  "ignoreGlobs": ["package-lock.json", "**/package-lock.json", "fixtures/**"],
  "minSeverity": "medium",
  "waivers": [
    {
      "sha256Prefix": "0123456789ab",
      "ruleId": "CK_AWS_ACCESS_KEY",
      "file": "fixtures/synthetic.env",
      "owner": "security-eng@example.com",
      "reason": "Synthetic CI test fixture",
      "expiresAt": "2027-12-31T00:00:00Z"
    }
  ],
  "customRules": [
    {
      "id": "acme-internal-token",
      "pattern": "acme_tok_[A-Za-z0-9]{24}",
      "severity": "high",
      "message": "Internal Acme token detected"
    }
  ]
}
```

- `allowlistSha256Prefixes`: Array of 12-hex SHA-256/HMAC finding prefixes to waive globally.
- `ignoreRules` / `disabledRules`: Arrays of rule IDs to suppress.
- `ignoreGlobs`: Array of path globs excluded before file discovery, `max-files` counting, and reading (and also applied in single-file mode).
- `minSeverity`: Optional severity floor (`critical`, `high`, `medium`, or `low`); findings below `minSeverity` are waived.
- `waivers`: Array of structured CordonKey CLI Pro waivers (`sha256Prefix` required; optional `ruleId`, `file`, `owner`, `reason`, and strict ISO-8601 `expiresAt`; expired waivers are ignored automatically).
- `customRules`: Up to 50 statically ReDoS-validated custom regex rules (`id`, `pattern`, optional `severity`, optional `message`).

## Deterministic Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | **PASS / ADVISORY** - Zero blocking secret or PII findings meeting `fail-severity`, OR advisory mode (`fail-on-finding: 'false'`) where `passed` may be `'false'` |
| `1` | **FINDINGS** - One or more unwaived secrets, HAR auth headers, or PII findings met `fail-severity` (when `fail-on-finding: 'true'`) |
| `2` | **ERROR** - Invalid/expired/monthly-only Pro license, directory exceeded tier cap, unreadable subdirectory (`EACCES`), depth `> 32` truncation, invalid policy/inputs, or path/symlink escape refused |

## Local Verification

```bash
npm test
```

## Live CordonKey Companions

Need zero-egress secret and PII scanning across your Atlassian Cloud workspaces or local IDE?

- **CordonKey CLI Pro Trust Center & Pricing:** [cordonkey-cli.revclamp.com](https://cordonkey-cli.revclamp.com/)
- **CordonKey PII & Secret Scanner for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/686752692](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira)
- **CordonKey PII & Secret Scanner for Confluence (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/469451228](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)
- **AuditPack for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/186366063](https://marketplace.atlassian.com/apps/186366063)
- **JetBrains IDE Plugins:** [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661) | [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672)
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
