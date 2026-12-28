# RevClamp CordonKey CI Gate (GitHub Action)

Zero-egress, zero-echo GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for linear-time secret, PII, `.env`, config, and HAR/Jira/Confluence export DLP scanning in CI/CD.

- **Strict Zero-Echo DLP Output:** Never prints raw matched secrets, private keys, payment cards, or SSNs to stdout, stderr, SARIF, JUnit XML, JSON, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, or PR comments. Emits only redacted previews (`[REDACTED_AWS_KEY]`, `[REDACTED_BEARER]`, `[REDACTED_CARD]`) plus a deterministic 12-hex `SHA-256` prefix for triage and waivers.
- **Zero Outbound Network Egress by Default:** `post-pr-comment` defaults to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto` (`0` bytes outbound traffic).
- **Strictly Linear `O(n)` Detectors:** 15 built-in secret, HAR 1.2, high-entropy, and Luhn/SSN PII detectors engineered without quadratic backtracking, short-circuiting truncated PEM blocks and matching bounded JWTs.
- **Defense-in-Depth Hardening:** Pure `node20` (no `bash` or `child_process`), immediate `::add-mask::` for runner secrets, `lstatSync` + `O_NOFOLLOW` symlink containment, SSRF/private-IP/redirect protection on opt-in PR comments, HTML/Markdown escaping, and hard UTF-8 caps (`<= 1 MiB` summary, `<= 64 KiB` PR comment).

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Unlimited single-file scanning (`<= 5 MiB`), `<= 25`-file Free directory evaluation (`demo-eval`), all 15 zero-echo secret/HAR/PII detectors, SARIF v2.1.0, JUnit XML 1.0, and HTML-escaped Job Summary |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAVE_LICENSE_KEY` / `license-file`), `0` bytes outbound license telemetry, up to `2,500` files per run, org SHA-256 waiver/allowlist `policy-file`, HAR/Jira/Confluence export deep-scan (`$39/mo` Team Monthly online cache leases do not unlock Action Pro offline mode) |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CLI Pro multi-repo org air-gapped Ed25519 `.lic` inside this GitHub Action, `0` bytes outbound license telemetry, up to `5,000` files per run, self-hosted VPC runner support |

Learn more at our Trust Center at [cordonkey.revclamp.com](https://cordonkey.revclamp.com/).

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
        uses: lhphong09t2/cordonkey-github-action@v1
        with:
          path: .
          policy-file: .github/cordonkey-policy.json
          fail-severity: high
          sarif-file: cordonkey-pro.sarif
```

## Deterministic Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | **PASS / ADVISORY** - Zero blocking secret or PII findings meeting `fail-severity`, OR advisory mode (`fail-on-finding: 'false'`) where `passed` may be `false` |
| `1` | **FINDINGS** - One or more unwaived secrets, HAR auth headers, or PII findings met `fail-severity` (when `fail-on-finding: 'true'`) |
| `2` | **ERROR** - Invalid/expired Pro license, directory exceeded Free `25`-file eval cap, path/symlink escape refused, or invalid inputs |

## Local Verification

```bash
npm test
```

## Live CordonKey Companions

Need zero-egress secret and PII scanning across your Atlassian Cloud workspaces or local IDE?

- **CordonKey PII & Secret Scanner for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/686752692](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira)
- **CordonKey PII & Secret Scanner for Confluence (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/469451228](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)
- **AuditPack for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/186366063](https://marketplace.atlassian.com/apps/186366063)
- **JetBrains IDE Plugins:** [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661) | [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672)
- **CordonKey CLI Pro Trust Center:** [cordonkey-cli.revclamp.com](https://cordonkey-cli.revclamp.com/)
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))
- **Trust Center & Offline Utilities:** [cordonkey.revclamp.com](https://cordonkey.revclamp.com/)

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
