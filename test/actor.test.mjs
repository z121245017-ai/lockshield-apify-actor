import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PPE_EVENTS,
  parseGitHubRepoSpec,
  runLockShieldActor,
} from '../src/runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SAMPLE_HAZARDOUS_LOCKFILE = JSON.stringify({
  name: 'demo-saas-app',
  version: '1.0.0',
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'demo-saas-app',
      version: '1.0.0',
      license: 'MIT',
    },
    'node_modules/agpl-pdf-engine': {
      version: '2.1.0',
      license: 'AGPL-3.0-only',
      resolved: 'https://registry.npmjs.org/agpl-pdf-engine/-/agpl-pdf-engine-2.1.0.tgz',
      integrity: 'sha512-abcdef',
      hasInstallScript: true,
    },
    'node_modules/expresss': {
      version: '4.19.0',
      license: 'MIT',
      resolved: 'http://insecure.example.com/expresss-4.19.0.tgz',
      integrity: 'sha1-1234567890abcdef',
    },
  },
});

const SAMPLE_CLEAN_CARGO_LOCK = `
version = 3

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c8e3592472072e6e22e0a54d5904d9febf8508f65fb8552499a1abc7d1078c3a"
`;

function createMockRuntime(budget = Infinity, prices = {}) {
  const charges = [];
  const dataset = [];
  const kvStore = new Map();
  const operations = [];
  const remaining = (event) => Math.floor(budget / (prices[event] ?? 1));

  return {
    charges,
    dataset,
    kvStore,
    operations,
    runtime: {
      log: { info: () => {}, warning: () => {}, error: () => {} },
      canCharge: (event) => remaining(event) > 0,
      async charge({ eventName, count }) {
        const chargedCount = Math.min(count, remaining(eventName));
        charges.push({ eventName, count, chargedCount });
        operations.push([eventName, chargedCount]);
        budget -= chargedCount * (prices[eventName] ?? 1);
        return {
          chargedCount,
          eventChargeLimitReached: remaining(eventName) === 0,
          chargeableWithinLimit: Object.fromEntries(Object.values(PPE_EVENTS).map((event) => [event, remaining(event)])),
        };
      },
      async pushData(item) {
        operations.push(['dataset']);
        dataset.push(item);
      },
      async setValue(key, value) {
        operations.push(['kv', key]);
        kvStore.set(key, value);
      },
    },
  };
}

test('Apify .actor metadata, input_schema, and output_schema JSON are valid and consistent', () => {
  const actorJson = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/actor.json'), 'utf8'));
  const inputSchema = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/input_schema.json'), 'utf8'));
  const outputSchema = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/output_schema.json'), 'utf8'));

  assert.equal(actorJson.actorSpecification, 1);
  assert.ok(actorJson.title.length <= 63);
  assert.equal(actorJson.input, './input_schema.json');
  assert.equal(actorJson.output, './output_schema.json');
  assert.equal(actorJson.dockerfile, '../Dockerfile');
  assert.ok(fs.existsSync(path.join(ROOT, 'Dockerfile')));
  assert.equal(inputSchema.schemaVersion, 1);
  assert.equal(outputSchema.actorOutputSchemaVersion, 1);
  assert.equal(outputSchema.type, 'object');
  assert.ok(outputSchema.properties.fullDataset?.template);
  assert.ok(outputSchema.properties.auditSummary?.template);
  assert.ok(inputSchema.properties.githubRepos);
  assert.ok(inputSchema.properties.lockfileUrls);
  assert.ok(inputSchema.properties.lockfileContent);
  assert.deepEqual(inputSchema.properties.deploymentMode.enum, ['saas', 'binary', 'internal']);
});

test('parseGitHubRepoSpec parses short specs, branches, and full HTTPS URLs', () => {
  assert.deepEqual(parseGitHubRepoSpec('owner/repo'), { owner: 'owner', repo: 'repo', ref: null });
  assert.deepEqual(parseGitHubRepoSpec('owner/repo@dev'), { owner: 'owner', repo: 'repo', ref: 'dev' });
  assert.deepEqual(parseGitHubRepoSpec('https://github.com/owner/repo/'), { owner: 'owner', repo: 'repo', ref: null });
  assert.deepEqual(parseGitHubRepoSpec('https://github.com/owner/repo/tree/release-1'), {
    owner: 'owner',
    repo: 'repo',
    ref: 'release-1',
  });
  assert.equal(parseGitHubRepoSpec('not a repo'), null);
});

test('Inline lockfile audit detects AGPL/install-script/HTTP/SHA-1, charges PPE events, and writes CycloneDX 1.5 + Markdown', async () => {
  const mock = createMockRuntime();
  const { summary, results } = await runLockShieldActor(
    {
      lockfileContent: SAMPLE_HAZARDOUS_LOCKFILE,
      filenameHint: 'package-lock.json',
      deploymentMode: 'saas',
      generateCycloneDxSbom: true,
      generateMarkdownReport: true,
    },
    mock.runtime
  );

  assert.equal(summary.auditedLockfiles, 1);
  assert.equal(summary.blockedLockfiles, 1);
  assert.equal(results.length, 1);
  assert.equal(mock.dataset.length, 1);

  const row = results[0];
  assert.ok(row.criticalCount >= 2, `Expected >=2 critical findings, got ${row.criticalCount}`);
  assert.ok(row.findings.some((f) => f.code === 'LICENSE_NETWORK_COPYLEFT_CONTAMINATION'));
  assert.ok(row.findings.some((f) => f.code === 'SUPPLY_LIFECYCLE_INSTALL_SCRIPT'));
  assert.ok(row.findings.some((f) => f.code === 'SUPPLY_INSECURE_HTTP_ORIGIN'));

  assert.deepEqual(
    mock.charges.map((c) => c.eventName),
    [PPE_EVENTS.LOCKFILE_AUDITED, PPE_EVENTS.CYCLONEDX_SBOM_GENERATED]
  );

  assert.ok(row.sbomKey && mock.kvStore.has(row.sbomKey));
  const sbom = mock.kvStore.get(row.sbomKey);
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.specVersion, '1.5');
  assert.ok(row.reportKey && typeof mock.kvStore.get(row.reportKey) === 'string');
  assert.ok(mock.kvStore.has('AUDIT_SUMMARY'));
});

test('GitHub repo discovery is lazy and preserves the last paid audit and SBOM', async () => {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url);
    if (req.url === '/repos/acme/web-app/contents') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify([
          {
            name: 'package-lock.json',
            type: 'file',
            download_url: `http://127.0.0.1:${server.address().port}/raw/package-lock.json`,
            html_url: 'https://github.com/acme/web-app/blob/main/package-lock.json',
          },
          {
            name: 'Cargo.lock',
            type: 'file',
            download_url: `http://127.0.0.1:${server.address().port}/raw/Cargo.lock`,
            html_url: 'https://github.com/acme/web-app/blob/main/Cargo.lock',
          },
        ])
      );
      return;
    }
    if (req.url === '/raw/package-lock.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(SAMPLE_HAZARDOUS_LOCKFILE);
      return;
    }
    if (req.url === '/raw/Cargo.lock') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(SAMPLE_CLEAN_CARGO_LOCK);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    // Charge limit = 2 stops cleanly after 1st lockfile (1 audit + 1 SBOM = 2 events)
    const mock = createMockRuntime(2);
    const { summary, results } = await runLockShieldActor(
      {
        githubRepos: ['acme/web-app'],
        deploymentMode: 'saas',
        generateCycloneDxSbom: true,
        generateMarkdownReport: false,
      },
      mock.runtime,
      {
        githubApiBase: `http://127.0.0.1:${port}`,
        githubRawBase: `http://127.0.0.1:${port}/raw`,
      }
    );

    assert.equal(summary.auditedLockfiles, 1);
    assert.equal(summary.stoppedDueToChargeLimit, true);
    assert.equal(results[0].filename, 'package-lock.json');
    assert.equal(mock.charges.length, 2);
    assert.deepEqual(requests, ['/repos/acme/web-app/contents', '/raw/package-lock.json']);
    assert.deepEqual(mock.operations, [
      [PPE_EVENTS.LOCKFILE_AUDITED, 1],
      [PPE_EVENTS.CYCLONEDX_SBOM_GENERATED, 1],
      ['kv', results[0].sbomKey],
      ['dataset'],
      ['kv', 'AUDIT_SUMMARY'],
    ]);

    // Unlimited run processes both lockfiles (npm + Cargo)
    const fullMock = createMockRuntime(Infinity);
    const fullRun = await runLockShieldActor(
      {
        githubRepos: ['acme/web-app'],
        deploymentMode: 'saas',
        generateCycloneDxSbom: false,
        generateMarkdownReport: false,
      },
      fullMock.runtime,
      {
        githubApiBase: `http://127.0.0.1:${port}`,
        githubRawBase: `http://127.0.0.1:${port}/raw`,
      }
    );
    assert.equal(fullRun.summary.auditedLockfiles, 2);
    assert.deepEqual(
      fullRun.results.map((r) => r.filename),
      ['package-lock.json', 'Cargo.lock']
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('A zero audit budget avoids remote reads and paid outputs', async () => {
  const mock = createMockRuntime(0);
  const { summary } = await runLockShieldActor(
    { lockfileUrls: ['https://example.test/package-lock.json'] },
    mock.runtime,
    { fetchFn: async () => assert.fail('Unexpected fetch') },
  );
  assert.equal(summary.auditedLockfiles, 0);
  assert.equal(summary.stoppedDueToChargeLimit, true);
  assert.deepEqual(mock.operations, [['kv', 'AUDIT_SUMMARY']]);
});
