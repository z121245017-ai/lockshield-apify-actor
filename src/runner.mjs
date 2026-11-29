import path from 'node:path';
import {
  DEPLOYMENT_MODES,
  LOCKSHIELD_VERSION,
  auditLockfile,
  exportCycloneDx15Sbom,
  exportMarkdownDueDiligenceReport,
} from './engine.mjs';

export const CANDIDATE_LOCKFILES = [
  'package-lock.json',
  'pnpm-lock.yaml',
  'Cargo.lock',
  'poetry.lock',
  'uv.lock',
];

export const PPE_EVENTS = {
  LOCKFILE_AUDITED: 'lockfile-audited',
  CYCLONEDX_SBOM_GENERATED: 'cyclonedx-sbom-generated',
};

export function parseGitHubRepoSpec(rawSpec) {
  const s = String(rawSpec || '').trim();
  if (!s) return null;

  // Accept https://github.com/owner/repo(/tree/branch)? or owner/repo(@branch)?
  const urlMatch = s.match(
    /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:\/tree\/([^/?#]+))?(?:\/)?$/i
  );
  if (urlMatch) {
    return { owner: urlMatch[1], repo: urlMatch[2], ref: urlMatch[3] || null };
  }

  const shortMatch = s.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:@([^\s]+))?$/);
  if (shortMatch) {
    return { owner: shortMatch[1], repo: shortMatch[2], ref: shortMatch[3] || null };
  }
  return null;
}

export function sanitizeKvKey(rawKey) {
  return String(rawKey || 'item')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 120) || 'item';
}

function defaultHeaders(githubToken) {
  const headers = {
    'User-Agent': `lockshield-apify-actor/${LOCKSHIELD_VERSION}`,
    Accept: 'application/vnd.github+json',
  };
  if (githubToken && typeof githubToken === 'string' && githubToken.trim()) {
    headers.Authorization = `Bearer ${githubToken.trim()}`;
  }
  return headers;
}

export async function discoverGitHubRepoLockfiles(spec, options = {}) {
  const fetchFn = options.fetchFn || globalThis.fetch;
  const apiBase = (options.githubApiBase || 'https://api.github.com').replace(/\/+$/, '');
  const rawBase = (options.githubRawBase || 'https://raw.githubusercontent.com').replace(/\/+$/, '');
  const headers = defaultHeaders(options.githubToken);

  const discovered = [];
  const candidateSet = new Set(CANDIDATE_LOCKFILES);

  // 1. Try GitHub Contents API on repo root to discover exact lockfiles present in 1 request
  const refQuery = spec.ref ? `?ref=${encodeURIComponent(spec.ref)}` : '';
  const contentsUrl = `${apiBase}/repos/${encodeURIComponent(spec.owner)}/${encodeURIComponent(spec.repo)}/contents${refQuery}`;
  let apiSucceeded = false;

  try {
    const res = await fetchFn(contentsUrl, { headers });
    if (res.ok) {
      const entries = await res.json();
      if (Array.isArray(entries)) {
        apiSucceeded = true;
        for (const entry of entries) {
          if (entry && entry.type === 'file' && candidateSet.has(entry.name) && entry.download_url) {
            const rawRes = await fetchFn(entry.download_url, { headers });
            if (rawRes.ok) {
              discovered.push({
                target: `${spec.owner}/${spec.repo}`,
                sourceUrl: entry.html_url || entry.download_url,
                filename: entry.name,
                content: await rawRes.text(),
              });
            }
          }
        }
      }
    }
  } catch {
    // Fall back to direct raw URL probes if GitHub API is unreachable or rate-limited
  }

  // 2. Fallback to raw.githubusercontent.com on requested ref or main/master
  if (!apiSucceeded && discovered.length === 0) {
    const refsToTry = spec.ref ? [spec.ref] : ['main', 'master'];
    for (const branch of refsToTry) {
      for (const name of CANDIDATE_LOCKFILES) {
        const rawUrl = `${rawBase}/${encodeURIComponent(spec.owner)}/${encodeURIComponent(spec.repo)}/${encodeURIComponent(branch)}/${name}`;
        try {
          const rawRes = await fetchFn(rawUrl, { headers });
          if (rawRes.ok) {
            discovered.push({
              target: `${spec.owner}/${spec.repo}@${branch}`,
              sourceUrl: rawUrl,
              filename: name,
              content: await rawRes.text(),
            });
          }
        } catch {
          // Ignore network miss for absent candidate lockfiles
        }
      }
      if (discovered.length > 0) break;
    }
  }

  return discovered;
}

export async function fetchRawLockfileUrl(rawUrl, options = {}) {
  const fetchFn = options.fetchFn || globalThis.fetch;
  const headers = { 'User-Agent': `lockshield-apify-actor/${LOCKSHIELD_VERSION}` };
  if (options.githubToken && rawUrl.includes('github')) {
    headers.Authorization = `Bearer ${options.githubToken.trim()}`;
  }
  const res = await fetchFn(rawUrl, { headers });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching lockfile URL: ${rawUrl}`);
  }
  const parsedUrl = new URL(rawUrl);
  const filename = path.basename(parsedUrl.pathname) || 'package-lock.json';
  return {
    target: rawUrl,
    sourceUrl: rawUrl,
    filename,
    content: await res.text(),
  };
}

export async function runLockShieldActor(input = {}, runtime = {}, options = {}) {
  const deploymentMode = DEPLOYMENT_MODES.includes(input.deploymentMode)
    ? input.deploymentMode
    : 'saas';
  const includeDev = Boolean(input.includeDev);
  const failOnUnknownLicense = Boolean(input.failOnUnknownLicense);
  const generateCycloneDxSbom = input.generateCycloneDxSbom !== false;
  const generateMarkdownReport = input.generateMarkdownReport !== false;
  const maxLockfiles = Math.max(1, Math.min(200, Number(input.maxLockfiles) || 25));

  const log = runtime.log || { info: () => {}, warning: () => {}, error: () => {} };
  const charge = async (eventName, count = 1) => {
    if (typeof runtime.charge === 'function') {
      return await runtime.charge({ eventName, count });
    }
    return { chargedCount: count, chargeLimitReached: false };
  };
  const pushData = async (item) => {
    if (typeof runtime.pushData === 'function') {
      await runtime.pushData(item);
    }
  };
  const setValue = async (key, value, opts) => {
    if (typeof runtime.setValue === 'function') {
      await runtime.setValue(key, value, opts);
    }
  };

  const targets = [];

  // 1. Inline lockfile content
  if (typeof input.lockfileContent === 'string' && input.lockfileContent.trim()) {
    targets.push({
      target: 'inline-input',
      sourceUrl: null,
      filename: String(input.filenameHint || 'package-lock.json').trim() || 'package-lock.json',
      content: input.lockfileContent,
    });
  }

  // 2. Direct raw lockfile URLs
  const lockfileUrls = Array.isArray(input.lockfileUrls) ? input.lockfileUrls : [];
  for (const url of lockfileUrls) {
    if (targets.length >= maxLockfiles) break;
    const trimmed = String(url || '').trim();
    if (!trimmed) continue;
    try {
      const item = await fetchRawLockfileUrl(trimmed, {
        ...options,
        githubToken: input.githubToken,
      });
      targets.push(item);
    } catch (err) {
      log.warning(`Skipped URL ${trimmed}: ${err.message}`);
      await pushData({
        target: trimmed,
        sourceUrl: trimmed,
        filename: null,
        ecosystem: null,
        deploymentMode,
        verdict: 'FETCH_ERROR',
        error: err.message,
      });
    }
  }

  // 3. GitHub repositories
  const githubRepos = Array.isArray(input.githubRepos) ? input.githubRepos : [];
  for (const rawSpec of githubRepos) {
    if (targets.length >= maxLockfiles) break;
    const spec = parseGitHubRepoSpec(rawSpec);
    if (!spec) {
      log.warning(`Invalid GitHub repository spec: ${rawSpec}`);
      await pushData({
        target: String(rawSpec || ''),
        sourceUrl: null,
        filename: null,
        ecosystem: null,
        deploymentMode,
        verdict: 'INVALID_REPO_SPEC',
        error: 'Expected owner/repo or https://github.com/owner/repo',
      });
      continue;
    }
    const found = await discoverGitHubRepoLockfiles(spec, {
      ...options,
      githubToken: input.githubToken,
    });
    if (found.length === 0) {
      await pushData({
        target: `${spec.owner}/${spec.repo}`,
        sourceUrl: `https://github.com/${spec.owner}/${spec.repo}`,
        filename: null,
        ecosystem: null,
        deploymentMode,
        verdict: 'NO_LOCKFILE_FOUND',
        error: `No root lockfile (${CANDIDATE_LOCKFILES.join(', ')}) found.`,
      });
      continue;
    }
    for (const f of found) {
      if (targets.length >= maxLockfiles) break;
      targets.push(f);
    }
  }

  const results = [];
  let stopDueToBudget = false;

  for (let i = 0; i < targets.length; i += 1) {
    if (stopDueToBudget) break;
    const item = targets[i];

    const report = auditLockfile(item.content, {
      filename: item.filename,
      deploymentMode,
      includeDev,
      failOnUnknownLicense,
    });

    const chargeRes = await charge(PPE_EVENTS.LOCKFILE_AUDITED, 1);
    if (chargeRes && chargeRes.chargeLimitReached) {
      stopDueToBudget = true;
    }

    const baseKey = sanitizeKvKey(`${i + 1}-${item.target}-${item.filename}`);
    let sbomKey = null;
    let reportKey = null;

    if (generateCycloneDxSbom && !stopDueToBudget) {
      const sbom = exportCycloneDx15Sbom(report, {
        applicationName: item.target,
        applicationVersion: '1.0.0',
        excludeDev: !includeDev,
      });
      sbomKey = `${baseKey}.cdx.json`;
      await setValue(sbomKey, sbom);
      const sbomCharge = await charge(PPE_EVENTS.CYCLONEDX_SBOM_GENERATED, 1);
      if (sbomCharge && sbomCharge.chargeLimitReached) {
        stopDueToBudget = true;
      }
    }

    if (generateMarkdownReport) {
      const md = exportMarkdownDueDiligenceReport(report, {
        lang: 'en',
        applicationName: item.target,
      });
      reportKey = `${baseKey}.report.md`;
      await setValue(reportKey, md, { contentType: 'text/markdown; charset=utf-8' });
    }

    const datasetRow = {
      target: item.target,
      sourceUrl: item.sourceUrl,
      filename: item.filename,
      lockfileFormat: report.lockfileFormat,
      ecosystem: report.ecosystem,
      deploymentMode: report.deploymentMode,
      verdict: report.status,
      complianceScore: report.complianceScore,
      totalDependencies: report.totalPackages,
      prodDependencies: report.prodPackages,
      devDependencies: report.devPackages,
      criticalCount: report.counts?.CRITICAL ?? report.counts?.critical ?? 0,
      highCount: report.counts?.HIGH ?? report.counts?.high ?? 0,
      mediumCount: report.counts?.MEDIUM ?? report.counts?.medium ?? 0,
      licenseBreakdown: report.licenseBreakdown,
      sbomKey,
      reportKey,
      findings: report.findings.map((f) => ({
        code: f.code,
        category: f.category,
        severity: f.severity,
        package: `${f.package}@${f.version}`,
        license: f.license,
        title: f.titleEn,
        detail: f.detailEn,
        remediation: f.remedyEn,
      })),
    };

    await pushData(datasetRow);
    results.push(datasetRow);
  }

  const summary = {
    engineVersion: LOCKSHIELD_VERSION,
    deploymentMode,
    auditedLockfiles: results.length,
    blockedLockfiles: results.filter((r) => r.verdict === 'BLOCKED' || r.criticalCount > 0).length,
    stoppedDueToChargeLimit: stopDueToBudget,
  };
  await setValue('AUDIT_SUMMARY', summary);

  return { summary, results };
}
