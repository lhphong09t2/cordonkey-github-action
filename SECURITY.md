# Security Policy - RevClamp CordonKey CI Gate

## Mandatory Workflow Hardening: Avoid `pull_request_target`

Never run `lhphong09t2/cordonkey-github-action` under `on: pull_request_target` when checking out untrusted fork code (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or `head.ref`):

1. `pull_request_target` executes with base-repository write privileges and access to repository secrets (including `REVCLAVE_LICENSE_KEY` or `GITHUB_TOKEN`).
2. An untrusted fork PR could alter repository files or symlinks in an attempt to exfiltrate secrets or manipulate base-branch checks.
3. Always use `on: pull_request` (which isolates untrusted forks from repository secrets) with least-privilege permissions:

```yaml
permissions:
  contents: read
  security-events: write
```

If you require sticky PR comments on fork PRs, use GitHub's two-workflow `workflow_run` artifact pattern instead of `pull_request_target` with fork checkout.

## Built-In Runtime Security Controls

- **Zero-Echo Secret & PII Reporting:** Raw matched secrets, private key bytes, HAR credentials, payment cards, and SSNs are never emitted into stdout, stderr, SARIF, JUnit XML, JSON reports, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, or PR comments. Only redacted previews and deterministic 12-hex `SHA-256` prefixes are reported.
- **Zero Shell Execution & Zero Dependencies:** Pure `node20` ESM entrypoint (`src/index.mjs`); zero `bash`, zero `child_process`, zero external npm packages (`dependencies: {}`).
- **Zero Outbound Network Egress by Default:** `post-pr-comment` defaults to `'false'`. Offline Ed25519 `.lic` verification runs locally via `node:crypto` against a pinned 44-byte Ed25519 SPKI DER public key (environment-variable public-key overrides are permanently disabled).
- **Symlink & Dangling-Symlink Root Containment:** Canonicalizes workspace roots via `fs.realpathSync` and walks every path segment with `fs.lstatSync`, rejecting escaping symlinks on reads (`path`, `policy-file`, `license-file`), refusing ANY symlink (including dangling leaf symlinks) on output writes (`sarif-file`, `junit-file`, `json-file`), and opening output files with `O_NOFOLLOW`.
- **Immediate Secret Masking & Active Output Redaction:** Emits `::add-mask::` for both real GitHub runner hyphenated env vars (`INPUT_LICENSE-KEY`, `INPUT_GITHUB-TOKEN`) and underscore/env aliases (`INPUT_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `CORDONKEY_LICENSE_JSON`, `INPUT_GITHUB_TOKEN`, `GITHUB_TOKEN`, plus contained `license-file`) before processing. Structured `.lic` JSON secrets mask only full/compact JSON, `signature`, and `licenseId` without corrupting generic JSON fields. Secrets are scrubbed BEFORE HTML/Markdown escaping and BEFORE final UTF-8 truncation.
- **SSRF & Redirect Hardening (Opt-In PR Comment Only):** Validates `GITHUB_API_URL` strictly (`https:` only, no credentials/query/fragments/`..`, blocks loopback/private/link-local/metadata IPs), enforces `redirect: 'error'` on every `fetch()`, handles non-JSON responses safely, and paginates PR comments across bounded `1..10` same-origin `Link: rel="next"` pages.
- **Prototype Pollution & XML/HTML Injection Defenses:**
  - Parses JSON/HAR/policy files with a reviver stripping `__proto__`, `constructor`, and `prototype`.
  - Escapes HTML (`&`, `<`, `>`, `"`, `'`) and Markdown control characters (`|`, `` ` ``, `[`, `]`, `(`, `)`) in summaries and PR comments, and strips XML 1.0 control bytes and lone UTF-16 surrogates in JUnit XML.
  - Enforces hard UTF-8 caps of `1,048,576` bytes (`1 MiB`) for `GITHUB_STEP_SUMMARY` and `65,536` bytes (`64 KiB`) for PR comments.

## Reporting a Vulnerability

Report security issues privately to `support@apps.revclamp.com`. Do not attach live secrets, HAR exports, production `.lic` signatures, or GitHub tokens to public GitHub issues.
