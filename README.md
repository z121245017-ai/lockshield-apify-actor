# LockShield — GitHub Lockfile AGPL/BUSL License, Supply-Chain & CycloneDX 1.5 SBOM Auditor

Automated Apify Actor for **SaaS M&A due diligence, CI/CD compliance gates, and AI agent security pipelines**. Point LockShield at any public (or token-authenticated) GitHub repositories, raw lockfile URLs, or pasted lockfile text to detect deal-blocking copyleft licenses, supply-chain hazards, and export deterministic **CycloneDX 1.5 JSON SBOMs**.

## Supported Ecosystems & Lockfiles

- **Node.js**: `package-lock.json` (v1 / v2 / v3), `pnpm-lock.yaml` (v6–v9)
- **Rust**: `Cargo.lock`
- **Python**: `poetry.lock`, `uv.lock`

## What It Checks

1. **3-Mode SPDX Boolean License Policy (`saas` / `binary` / `internal`)**:
   - Evaluates compound `OR` / `AND` / `WITH` SPDX expressions accurately (so dual-licensed `MIT OR AGPL-3.0-only` resolves cleanly to `MIT`, whereas `MIT AND AGPL-3.0-only` triggers a blocker).
   - Flags SaaS network-copyleft & source-available blockers (`AGPL-3.0`, `SSPL-1.0`, `BUSL-1.1`, `FSL-1.1`, `ELv2`, `Commons-Clause`, `CC-BY-NC`) and binary strong-copyleft (`GPL-2.0`, `GPL-3.0`).
2. **Supply-Chain Threat Heuristics**:
   - Arbitrary `preinstall` / `install` / `postinstall` lifecycle scripts and native build hooks (`hasInstallScript` / `requiresBuild`).
   - Unencrypted `http://` tarball origins and mutable unpinned Git branch/tag references.
   - Deprecated `SHA-1` / `MD5` integrity hashes.
   - Damerau-Levenshtein distance-1 & adjacent-swap typosquatting detection against top npm, PyPI, and Cargo packages.
3. **Deterministic Artifacts (Key-Value Store)**:
   - **CycloneDX 1.5 JSON SBOM** (`*.cdx.json`) with reproducible UUIDv5 serial numbers and `pkg:` PURLs.
   - **Executive Markdown Due-Diligence Report** (`*.report.md`).

## Example Input

```json
{
  "githubRepos": [
    "z121245017-ai/novacraft-x402-api"
  ],
  "deploymentMode": "saas",
  "includeDev": false,
  "failOnUnknownLicense": false,
  "generateCycloneDxSbom": true,
  "generateMarkdownReport": true,
  "maxLockfiles": 25
}
```

## Pay-Per-Event (PPE) Billing Events

The Actor checks affordability before reading a lockfile and bills each event before writing its output. The Markdown report is included with the audit.

| Event Name | Trigger | Recommended Price |
| :--- | :--- | :---: |
| `lockfile-audited` | 1 full lockfile SPDX + supply-chain audit pushed to Dataset | `$0.05` |
| `cyclonedx-sbom-generated` | 1 CycloneDX 1.5 JSON SBOM written to Key-Value Store (optional) | `$0.05` |

Runs on lightweight `256 MB` Node.js 20 containers with zero browser overhead.

## Local Verification

```bash
npm test
```

## License

MIT — built by NovaCraft Studio (`https://github.com/z121245017-ai`).
