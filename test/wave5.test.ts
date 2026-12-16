import { strict as assert } from 'node:assert';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { analyze, auditInstallHooks, auditLockfile, sarif, severityOf, shouldFail } from '../src/index.js';

const cli = join(process.cwd(), 'src/cli.ts');
const tsx = join(process.cwd(), 'node_modules/tsx/dist/cli.mjs');

function runCli(args: string[], cwd: string) {
  return spawnSync(process.execPath, [tsx, cli, ...args], { cwd, encoding: 'utf8' });
}

test('MCP server tool and resource handlers detect PF009, PF010, PF011 and auto-repair cleanly via --emit-diff', t => {
  const root = mkdtempSync(join(tmpdir(), 'patchforge-mcp-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  cpSync('src/patcher/guards.ts', join(root, 'guards.ts'));

  const serverFile = join(root, 'mcp-server.ts');
  const source = `import { execSync } from 'node:child_process';
import * as fs from 'node:fs';

declare const mcpServer: {
  tool(name: string, desc: string, handler: (args: { ref: string; url: string }) => unknown): void;
  registerTool(name: string, config: { title: string }, handler: (args: { filePath: string }) => unknown): void;
};

mcpServer.tool('git_log', 'Inspect commit history', async ({ ref }) => {
  return execSync(\`git log --oneline \${ref}\`);
});

mcpServer.registerTool('read_doc', { title: 'Read doc' }, async ({ filePath }) => {
  return fs.readFileSync(filePath, 'utf8');
});

mcpServer.tool('fetch_remote', 'Fetch remote page', async ({ url }) => {
  return fetch(url, { method: 'GET' });
});
`;
  writeFileSync(serverFile, source);
  const initial = analyze([serverFile]);
  assert.deepEqual(initial.map(f => f.ruleId).sort(), ['PF009', 'PF010', 'PF011']);

  writeFileSync(join(root, 'repair.json'), JSON.stringify({
    guardsModule: './guards.js',
    baseDirectory: '/workspace',
    allowedHosts: ['1.1.1.1'],
  }));

  const res = runCli(['--emit-diff', '--repair-config', 'repair.json', 'mcp-server.ts'], root);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(readFileSync(serverFile, 'utf8'), source);

  execFileSync('git', ['apply', '-'], { cwd: root, input: res.stdout });
  const repaired = readFileSync(serverFile, 'utf8');
  assert.match(repaired, /execFileSync as __patchforge\d+ \} from "node:child_process"/);
  assert.match(repaired, /__patchforge\d+\("git", \["log", "--oneline", "--", ref\], \{ shell: false \}\)/);
  assert.match(repaired, /safePath as __patchforge\d+ \} from "\.\/guards\.js"/);
  assert.match(repaired, /fs\.readFileSync\(__patchforge\d+\("\/workspace", filePath\), 'utf8'\)/);
  assert.match(repaired, /safeUrl as __patchforge\d+ \} from "\.\/guards\.js"/);
  assert.match(repaired, /fetch\(__patchforge\d+\(url, \["1\.1\.1\.1"\]\), \{ \.\.\.\{ method: 'GET' \}, redirect: "error" \}\)/);

  assert.deepEqual(analyze([serverFile]), []);
});

test('guarded MCP handlers produce zero false positives', () => {
  for (const fixture of [
    'corpus/clean/mcp-tool-exec-guarded/main.ts',
    'corpus/clean/mcp-resource-path-guarded/main.ts',
    'corpus/clean/mcp-tool-ssrf-guarded/main.ts',
  ]) {
    assert.deepEqual(analyze([fixture]), [], `expected 0 findings for ${fixture}`);
  }
});

test('audits dangerous lifecycle hooks and insecure git+http or non-HTTPS lockfile protocols', () => {
  assert.deepEqual(auditInstallHooks('corpus/positive/hook-curl-pipe/package.json').map(f => f.ruleId), ['PF101']);
  assert.deepEqual(auditInstallHooks('corpus/positive/hook-eval-fetch/package.json').map(f => f.ruleId), ['PF105']);
  assert.deepEqual(auditInstallHooks('corpus/positive/hook-shell-eval/package.json').map(f => f.ruleId), ['PF105']);
  assert.deepEqual(auditInstallHooks('corpus/clean/hook-benign-build/package.json'), []);

  assert.deepEqual(auditLockfile('corpus/positive/lock-git-http/pnpm-lock.yaml').map(f => f.ruleId), ['PF205']);
  assert.deepEqual(auditLockfile('corpus/positive/lock-http-tarball/package-lock.json').map(f => f.ruleId), ['PF205']);
  assert.deepEqual(auditLockfile('corpus/positive/lock-dangerous-script/package-lock.json').map(f => f.ruleId), ['PF206']);
  assert.deepEqual(auditLockfile('corpus/clean/lock-https-tarball/package-lock.json'), []);
});

test('CLI --fail-on enforces deterministic severity thresholds alongside SARIF 2.1.0 output', () => {
  assert.equal(severityOf('PF009'), 'critical');
  assert.equal(severityOf('PF010'), 'high');
  assert.equal(severityOf('PF202'), 'medium');
  assert.equal(severityOf('PF104'), 'low');

  // Critical MCP command injection fails --fail-on critical and emits valid SARIF 2.1.0.
  const critFail = runCli(['--fail-on', 'critical', 'corpus/positive/mcp-tool-exec/main.ts'], process.cwd());
  assert.equal(critFail.status, 1);
  const critDoc = JSON.parse(critFail.stdout);
  assert.equal(critDoc.version, '2.1.0');
  assert.equal(critDoc.runs[0].results[0].ruleId, 'PF009');
  assert.equal(critDoc.runs[0].results[0].level, 'error');
  assert.equal(critDoc.runs[0].results[0].properties.severity, 'critical');

  // High-severity MCP path traversal passes --fail-on critical, fails --fail-on high.
  const highBelowCrit = runCli(['--fail-on', 'critical', 'corpus/positive/mcp-tool-path/main.ts'], process.cwd());
  assert.equal(highBelowCrit.status, 0);
  const highAtHigh = runCli(['--fail-on', 'high', 'corpus/positive/mcp-tool-path/main.ts'], process.cwd());
  assert.equal(highAtHigh.status, 1);

  // Medium-severity lockfile issue passes --fail-on high, fails --fail-on medium.
  const medBelowHigh = runCli(['--fail-on', 'high', 'corpus/positive/lock-git-ref/pnpm-lock.yaml'], process.cwd());
  assert.equal(medBelowHigh.status, 0);
  const medAtMed = runCli(['--fail-on', 'medium', 'corpus/positive/lock-git-ref/pnpm-lock.yaml'], process.cwd());
  assert.equal(medAtMed.status, 1);

  // Clean fixture exits 0 even under --fail-on low.
  const cleanLow = runCli(['--fail-on', 'low', 'corpus/clean/mcp-resource-path-guarded/main.ts'], process.cwd());
  assert.equal(cleanLow.status, 0);
  assert.equal(JSON.parse(cleanLow.stdout).runs[0].results.length, 0);

  // Invalid severity exits non-zero with helpful error.
  const bad = runCli(['--fail-on', 'extreme', 'corpus/clean/mcp-resource-path-guarded/main.ts'], process.cwd());
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /Invalid --fail-on severity/);

  // Library helper shouldFail matches CLI behavior.
  const findings = analyze(['corpus/positive/mcp-tool-ssrf/main.ts']);
  assert.equal(shouldFail(findings, 'high'), true);
  assert.equal(shouldFail(findings, 'critical'), false);
  const doc = sarif(findings);
  assert.equal(doc.runs[0].tool.driver.rules[0].properties.severity, 'high');
});
