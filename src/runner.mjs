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

async function* iterateGitHubRepoLockfiles(spec, options) {
  const fetchFn = options.fetchFn || globalThis.fetch;
  const apiBase = (options.githubApiBase || 'https://api.github.com').replace(/\/+$/, '');
  const rawBase = (options.githubRawBase || 'https://raw.githubusercontent.com').replace(/\/+$/, '');
  const headers = defaultHeaders(options.githubToken);
  const canRead = options.canRead || (() => true);
  const candidateSet = new Set(CANDIDATE_LOCKFILES);

  // 1. List lockfiles in one GitHub API request, then stream their contents.
  const refQuery = spec.ref ? `?ref=${encodeURIComponent(spec.ref)}` : '';
  const contentsUrl = `${apiBase}/repos/${encodeURIComponent(spec.owner)}/${encodeURIComponent(spec.repo)}/contents${refQuery}`;
  let apiSucceeded = false;

  try {
    if (!await canRead()) return;
    const res = await fetchFn(contentsUrl, { headers });
    if (res.ok) {
      const entries = await res.json();
      if (Array.isArray(entries)) {
        apiSucceeded = true;
        for (const entry of entries) {
          if (entry?.type !== 'file' || !candidateSet.has(entry.name) || !entry.download_url) continue;
          if (!await canRead()) return;
          const rawRes = await fetchFn(entry.download_url, { headers });
          if (rawRes.ok) {
            yield {
              target: `${spec.owner}/${spec.repo}`,
              sourceUrl: entry.html_url || entry.download_url,
              filename: entry.name,
              content: await rawRes.text(),
            };
          }
        }
      }
    }
  } catch {
    // Fall back to raw URL probes if the API listing is unavailable.
  }

  if (apiSucceeded) return;

  // 2. Probe raw URLs on the requested ref or main/master.
  const refsToTry = spec.ref ? [spec.ref] : ['main', 'master'];
  for (const branch of refsToTry) {
    let foundInBranch = false;
    for (const name of CANDIDATE_LOCKFILES) {
      if (!await canRead()) return;
      const rawUrl = `${rawBase}/${encodeURIComponent(spec.owner)}/${encodeURIComponent(spec.repo)}/${encodeURIComponent(branch)}/${name}`;
      try {
        const rawRes = await fetchFn(rawUrl, { headers });
        if (rawRes.ok) {
          const content = await rawRes.text();
          foundInBranch = true;
          yield { target: `${spec.owner}/${spec.repo}@${branch}`, sourceUrl: rawUrl, filename: name, content };
        }
      } catch {
        // Ignore absent candidate lockfiles.
      }
    }
    if (foundInBranch) return;
  }
}

export async function discoverGitHubRepoLockfiles(spec, options = {}) {
  const files = [];
  for await (const file of iterateGitHubRepoLockfiles(spec, options)) files.push(file);
  return files;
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
  const unavailableEvents = new Set();
  const canCharge = async (eventName) => !unavailableEvents.has(eventName) &&
    (await runtime.canCharge?.(eventName)) !== false;
  const charge = async (eventName) => {
    if (typeof runtime.charge !== 'function') return true;
    const result = await runtime.charge({ eventName, count: 1 });
    for (const [event, count] of Object.entries(result?.chargeableWithinLimit ?? {})) {
      if (count < 1) unavailableEvents.add(event);
    }
    const charged = result?.chargedCount === 1;
    if (!charged || result.eventChargeLimitReached) unavailableEvents.add(eventName);
    return charged;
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

  const results = [];
  let stopDueToBudget = false;
  async function canRead() {
    if (results.length >= maxLockfiles) return false;
    if (await canCharge(PPE_EVENTS.LOCKFILE_AUDITED)) return true;
    stopDueToBudget = true;
    return false;
  }

  async function* sources() {
    if (typeof input.lockfileContent === 'string' && input.lockfileContent.trim()) {
      if (!await canRead()) return;
      yield {
        target: 'inline-input',
        sourceUrl: null,
        filename: String(input.filenameHint || 'package-lock.json').trim() || 'package-lock.json',
        content: input.lockfileContent,
      };
    }

    const lockfileUrls = Array.isArray(input.lockfileUrls) ? input.lockfileUrls : [];
    for (const url of lockfileUrls) {
      const trimmed = String(url || '').trim();
      if (!trimmed) continue;
      if (!await canRead()) return;
      let item;
      try {
        item = await fetchRawLockfileUrl(trimmed, { ...options, githubToken: input.githubToken });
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
        continue;
      }
      yield item;
    }

    const githubRepos = Array.isArray(input.githubRepos) ? input.githubRepos : [];
    for (const rawSpec of githubRepos) {
      if (!await canRead()) return;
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
      let found = false;
      for await (const file of iterateGitHubRepoLockfiles(spec, {
        ...options,
        githubToken: input.githubToken,
        canRead,
      })) {
        found = true;
        yield file;
      }
      if (!found) {
        await pushData({
          target: `${spec.owner}/${spec.repo}`,
          sourceUrl: `https://github.com/${spec.owner}/${spec.repo}`,
          filename: null,
          ecosystem: null,
          deploymentMode,
          verdict: 'NO_LOCKFILE_FOUND',
          error: `No root lockfile (${CANDIDATE_LOCKFILES.join(', ')}) found.`,
        });
      }
    }
  }

  for await (const item of sources()) {
    const report = auditLockfile(item.content, {
      filename: item.filename,
      deploymentMode,
      includeDev,
      failOnUnknownLicense,
    });

    if (!await charge(PPE_EVENTS.LOCKFILE_AUDITED)) {
      stopDueToBudget = true;
      break;
    }

    const baseKey = sanitizeKvKey(`${results.length + 1}-${item.target}-${item.filename}`);
    let sbomKey = null;
    let reportKey = null;

    if (generateCycloneDxSbom) {
      if (await canCharge(PPE_EVENTS.CYCLONEDX_SBOM_GENERATED)) {
        const sbom = exportCycloneDx15Sbom(report, {
          applicationName: item.target,
          applicationVersion: '1.0.0',
          excludeDev: !includeDev,
        });
        if (await charge(PPE_EVENTS.CYCLONEDX_SBOM_GENERATED)) {
          sbomKey = `${baseKey}.cdx.json`;
          await setValue(sbomKey, sbom);
        }
      }
      if (!sbomKey) stopDueToBudget = true;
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
