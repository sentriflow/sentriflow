import { afterAll, expect, test } from 'bun:test';
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync,
  realpathSync, rmSync, symlinkSync, truncateSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { MAX_CONFIG_SIZE } from '@sentriflow/core';

const entry = resolve(import.meta.dir, '../index.ts');
const root = realpathSync(mkdtempSync(join(tmpdir(), 'sf-assessment-')));
const config = 'version 15.2\nhostname private-edge\nenable password private-password\nno ip source-route\n';
const captures = join(root, 'captures');
mkdirSync(captures);
writeFileSync(join(captures, 'edge.cfg'), config);
writeFileSync(join(captures, 'branch.cfg'), config.replace('private-edge', 'private-branch'));

afterAll(() => rmSync(root, { recursive: true, force: true }));

function run(args: string[], stdin?: string) {
  const result = Bun.spawnSync([process.execPath, entry, '--no-config', ...args], {
    cwd: root,
    env: { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' },
    stdout: 'pipe',
    stderr: 'pipe',
    ...(stdin !== undefined && { stdin: new TextEncoder().encode(stdin) }),
  });
  return { code: result.exitCode, stdout: result.stdout.toString(), stderr: result.stderr.toString() };
}

function html(destination: string): string {
  return readFileSync(join(root, destination, 'assessment.html'), 'utf8');
}

test('writes both artifacts and preserves JSON stdout and the finding exit code', () => {
  const args = ['captures/edge.cfg', '-q', '--gate-rule', 'NET-AAA-003', '-v', 'cisco-ios'];
  const plain = run(args);
  expect(plain.code).toBe(1);
  const reported = run([
    ...args, '--report', 'both', '--report-format=html,xlsx', '--report-title', 'Access & operations',
  ]);
  expect(reported).toEqual(plain);
  const output = html('both');
  expect(output).toContain('Access &amp; operations');
  expect(output).toContain('captures/edge.cfg');
  expect(output).toContain('NET-AAA-003');
  expect(output).not.toContain('private-password');
  expect(output).not.toContain(root);
  const withProvenance = run([...args, '--provenance']);
  expect(output).toContain(JSON.parse(withProvenance.stdout).provenance.ruleSelection.sha256);
  const xlsx = readFileSync(join(root, 'both', 'assessment.xlsx'));
  expect(xlsx.subarray(0, 4).toString('hex')).toBe('504b0304');
});

test.each([['human', 'html'], ['sarif', 'xlsx']] as const)(
  'preserves %s stdout on a multi-file worker scan and writes only %s',
  (format, fileFormat) => {
    const args = ['captures/edge.cfg', 'captures/branch.cfg', '--jobs', '2', '--format', format];
    const output = run([...args, '--report', format, '--report-format', fileFormat]);
    expect(output).toEqual(run(args));
    expect(output.code).toBe(1);
    expect(readdirSync(join(root, format))).toEqual([`assessment.${fileFormat}`]);
  },
);

test('reports standard input using the same scan as stdout', () => {
  const args = ['-', '--vendor=cisco-ios', '--fail-on=never'];
  expect(run([...args, '--report=stdin'], config)).toEqual(run(args, config));
  const output = html('stdin');
  expect(output).toContain('Standard input');
  expect(output).toContain('NET-AAA-003');
  expect(readdirSync(join(root, 'stdin'))).toEqual(['assessment.html']);
});

test('uses distinct relative labels for captures with the same basename', () => {
  mkdirSync(join(root, 'other-captures'));
  writeFileSync(join(root, 'other-captures', 'edge.cfg'), config);
  const result = run([
    'captures/edge.cfg', 'other-captures/edge.cfg', '--report', 'same-basename', '--fail-on', 'never',
  ]);
  expect(result.code).toBe(0);
  const output = html('same-basename');
  expect(output).toContain('>captures/edge.cfg</');
  expect(output).toContain('>other-captures/edge.cfg</');
});

function reportedFiles(destination: string): number {
  return html(destination).match(/<tr id="device-/g)?.length ?? 0;
}

test('counts a capture named twice on the command line once', () => {
  const args = ['captures/edge.cfg', './captures/edge.cfg', join(root, 'captures/edge.cfg'), '--fail-on', 'never'];
  expect(run([...args, '--report', 'duplicate-names'])).toEqual(run(args));
  expect(run(['captures/edge.cfg', '--fail-on', 'never', '--report', 'single-name']).code).toBe(0);
  expect(reportedFiles('duplicate-names')).toBe(1);
  expect(html('duplicate-names')).not.toContain('edge.cfg (2)');
  const totals = (output: string) => [
    output.match(/<dl class="metrics">[\s\S]*?<\/dl>/)?.[0],
    output.match(/<p class="finding-totals">[\s\S]*?<\/p>/)?.[0],
  ];
  expect(totals(html('duplicate-names'))).toEqual(totals(html('single-name')));
  expect(html('duplicate-names')).toContain('<dd>1 / 1</dd>');
});

test.skipIf(process.platform === 'win32')('counts a directory capture reached through a symlink once', () => {
  const dir = join(root, 'aliased-captures');
  mkdirSync(dir);
  writeFileSync(join(dir, 'edge.cfg'), config);
  symlinkSync('edge.cfg', join(dir, 'link.cfg'));
  const args = ['-D', 'aliased-captures', '--fail-on', 'never'];
  expect(run([...args, '--report', 'duplicate-symlink'])).toEqual(run(args));
  expect(reportedFiles('duplicate-symlink')).toBe(1);
  expect(html('duplicate-symlink')).not.toContain('(2)');
});

test('labels a capture without statements as such in file and inventory reports', () => {
  const dir = join(root, 'statement-free');
  mkdirSync(dir);
  writeFileSync(join(dir, 'comments.cfg'), '! export header\n!\n');
  writeFileSync(join(root, 'statement-free.json'), JSON.stringify({ devices: [{ deviceId: 'quiet-edge', path: 'comments.cfg' }] }));
  for (const [destination, args] of [
    ['no-statements-file', ['statement-free/comments.cfg', '-v', 'cisco-ios']],
    ['no-statements-inventory', ['-D', 'statement-free', '-v', 'cisco-ios', '--inventory', 'statement-free.json']],
  ] as const) {
    const plain = run([...args]);
    expect(plain.code).toBe(2);
    expect(run([...args, '--report', destination])).toEqual(plain);
    const output = html(destination);
    expect(output).toContain('<td>No statements');
    expect(output).toContain('1 file without statements');
    expect(output).not.toMatch(/scan failed/i);
  }
});

test('writes a report for an undetected vendor and preserves exit 2', () => {
  const args = ['-'];
  const input = 'This is not a configuration.\n';
  const plain = run(args, input);
  expect(plain.code).toBe(2);
  expect(run([...args, '--report', 'undetected'], input)).toEqual(plain);
  expect(html('undetected')).toMatch(/undetected|vendor undetected/i);
});

test.skipIf(process.platform === 'win32')('assigns findings to the inventory alias and counts discovery warnings', () => {
  const dir = join(root, 'inventory-captures');
  mkdirSync(dir);
  writeFileSync(join(dir, 'physical.cfg'), config);
  symlinkSync('physical.cfg', join(dir, 'alias.cfg'));
  writeFileSync(join(dir, 'oversized.cfg'), '');
  truncateSync(join(dir, 'oversized.cfg'), MAX_CONFIG_SIZE + 1);
  writeFileSync(join(root, 'devices.json'), JSON.stringify({ devices: [
    { deviceId: 'expected-edge', path: 'alias.cfg', capturedAt: '2999-01-01T00:00:00Z' },
    { deviceId: 'missing-edge', path: 'missing.cfg' },
  ] }));
  const args = ['-D', 'inventory-captures', '--inventory', 'devices.json', '--inventory-max-age-hours', '24', '--fail-on', 'never'];
  expect(run([...args, '--report', 'inventory'])).toEqual(run(args));
  const output = html('inventory');
  for (const text of ['alias.cfg', 'expected-edge', 'missing-edge', 'NET-AAA-003']) {
    expect(output).toContain(text);
  }
  expect(output).toContain('1 discovery warning.');
  expect(output).toMatch(/future/i);
  expect(output).not.toContain('physical.cfg');
  expect(output).not.toContain('oversized.cfg');
});

const customFinding = `{
  id: 'NET-AAA-003', selector: 'hostname',
  metadata: { level: 'error', owner: 'tests', obu: 'tests', description: 'Private guidance canary' },
  check: (node) => ({
    passed: false, ruleId: 'NET-AAA-003', nodeId: node.id, level: 'error', loc: node.loc,
    message: 'Private finding canary /path-canary /var/canary/private.cfg C:\\\\internal-canary\\\\note.txt',
  }),
}`;
const throwingRule = `{
  id: 'TEST-THROWS', selector: 'hostname',
  metadata: { level: 'error', owner: 'tests', obu: 'tests' },
  check: () => { throw new Error('execution canary'); },
}`;
writeFileSync(join(root, 'report-pack.mjs'), `
  export default {
    name: 'report-test', version: '1.0.0', publisher: 'tests', priority: 500,
    rules: [${customFinding}, ${throwingRule}],
  };
`);

test('excludes failed evaluations even when suppressed and redacts paths from internal findings', () => {
  const input = config.replace('hostname', '! sentriflow-disable-next-line TEST-THROWS -- fixture\nhostname');
  const result = run([
    '-', '-v', 'cisco-ios', '--fail-on', 'never', '--report', 'failed-evaluation', '--pack', 'report-pack.mjs',
  ], input);
  expect(result.code).toBe(0);
  expect(result.stdout).toContain('execution canary');
  expect(JSON.parse(result.stdout).suppressed).toHaveLength(1);
  const output = html('failed-evaluation');
  expect(output).toContain('<td>Partial');
  expect(output).toContain('Suppressed evaluations</dt><dd>0');
  expect(output).toContain('Private finding canary');
  for (const text of ['execution canary', 'TEST-THROWS', '/path-canary', '/var/canary', 'internal-canary']) {
    expect(output).not.toContain(text);
  }
});

writeFileSync(join(root, 'malformed-pack.mjs'), `
  export default {
    name: 'malformed-report-test', version: '1.0.0', publisher: 'tests', priority: 500,
    rules: [${customFinding.replace('passed: false', "passed: 'false'")}],
  };
`);

writeFileSync(join(root, 'critical-pack.mjs'), `
  export default {
    name: 'critical-report-test', version: '1.0.0', publisher: 'tests', priority: 500,
    rules: [${customFinding.replace("nodeId: node.id, level: 'error'", "nodeId: node.id, level: 'critical'")}],
  };
`);

test('explains a rule result with an unknown severity instead of blaming the report directory', () => {
  const args = ['captures/edge.cfg', '--pack', 'critical-pack.mjs', '--fail-on', 'never'];
  const plain = run(args);
  expect(plain.stdout).toContain('"critical"');
  const result = run([...args, '--report', 'critical-level']);
  expect(result.code).toBe(2);
  expect(result.stdout).toBe(plain.stdout);
  expect(result.stderr).toContain('Cannot build the assessment report');
  expect(result.stderr).toContain('a level of error, warning or info');
  expect(result.stderr).not.toContain('Could not write');
  expect(existsSync(join(root, 'critical-level'))).toBe(false);
});

const capturePaths = ['captures/edge.cfg', 'captures/branch.cfg'];
test.each([
  ['single file', [capturePaths[0]!]],
  ['quiet multi-file scan', [...capturePaths, '-q']],
  ['quiet directory scan', ['-D', 'captures', '-q']],
  ['human output with workers', [...capturePaths, '--jobs', '2', '-f', 'human']],
  ['SARIF output with workers', ['-D', 'captures', '--jobs', '2', '-f', 'sarif']],
] as const)('rejects a malformed passed value in a %s without changing stdout', (mode, scanArgs) => {
  const args = [...scanArgs, '--pack', 'malformed-pack.mjs', '--fail-on', 'never'];
  const plain = run(args);
  expect(plain.code).toBe(0);
  expect(plain.stderr).not.toContain('parallel scanning is unavailable');
  const destination = `malformed-${mode.replaceAll(' ', '-')}`;
  const result = run([...args, '--report', destination]);
  expect(result.code).toBe(2);
  expect(result.stdout).toBe(plain.stdout);
  expect(result.stderr).toContain('invalid passed value');
  expect(existsSync(join(root, destination))).toBe(false);
});

test.each(['executive', 'anonymised'] as const)('keeps custom built-in ID overrides private for %s', (audience) => {
  const result = run([
    'captures/edge.cfg', '--report', audience, '--report-audience', audience,
    '--report-title', 'Private title canary', '--pack', 'report-pack.mjs', '--fail-on', 'never',
  ]);
  expect(result.code).toBe(0);
  expect(result.stdout).toContain('Private finding canary');
  const output = html(audience);
  for (const text of [
    'NET-AAA-003', 'Private guidance canary', 'Private finding canary', 'Private title canary',
    'edge.cfg', 'private-edge', root,
  ]) {
    expect(output).not.toContain(text);
  }
});

test('marks a file with no selected vendor rules as partial without changing the scan exit code', () => {
  writeFileSync(join(root, 'no-rules.mjs'), 'export default { includeDefaults: false };');
  const args = ['captures/edge.cfg', '--config', 'no-rules.mjs', '-v', 'cisco-ios'];
  const result = run([...args, '--report', 'no-rules']);
  expect(result).toEqual(run(args));
  expect(result.code).toBe(0);
  expect(html('no-rules')).toContain('<td>Partial');
});

test('rolls back the first artifact if the second already exists', () => {
  const destination = join(root, 'collision');
  mkdirSync(destination);
  writeFileSync(join(destination, 'assessment.xlsx'), 'preserve workbook');
  const args = ['captures/edge.cfg', '--fail-on', 'never'];
  const result = run([...args, '--report', destination, '--report-format', 'html,xlsx']);
  expect(result.code).toBe(2);
  expect(result.stdout).toBe(run(args).stdout);
  expect(result.stderr).toContain('assessment.xlsx already exists');
  expect(readFileSync(join(destination, 'assessment.xlsx'), 'utf8')).toBe('preserve workbook');
  expect(readdirSync(destination)).toEqual(['assessment.xlsx']);
});

test.skipIf(process.platform === 'win32')('preserves a dangling output symlink', () => {
  const destination = join(root, 'symlink');
  mkdirSync(destination);
  const outputPath = join(destination, 'assessment.html');
  symlinkSync('absent-target', outputPath);
  const result = run(['captures/edge.cfg', '--report', destination]);
  expect(result.code).toBe(2);
  expect(readlinkSync(outputPath)).toBe('absent-target');
  expect(existsSync(join(destination, 'absent-target'))).toBe(false);
  expect(readdirSync(destination)).toEqual(['assessment.html']);
});

test.each([
  ['captures/edge.cfg', '--report'],
  ['captures/edge.cfg', '--report-format=xlsx'],
  ['captures/edge.cfg', '--report-scope=security'],
  ['-D', 'captures', '--report=invalid', '--report-scope=unknown'],
  ['-D', 'captures', '--report=invalid', '--report-scope='],
  ['-D', 'captures', '--report=invalid', '--report-scope=complete', '--report-scope=security'],
  ['-D', 'captures', '--report=invalid', '--report-scope=consistency', '--report-title=Unused'],
  ['captures/edge.cfg', '--report=invalid', '--report-scope=consistency'],
  ['captures/edge.cfg', '--report=invalid', '--report-format=pdf'],
  ['captures/edge.cfg', '--report=invalid', '--report-format=html,html'],
  ['captures/edge.cfg', '--report=invalid', '--report-audience=anonymous'],
  ['captures/edge.cfg', '--report=invalid', '--report-title', '--quiet'],
  ['captures/edge.cfg', '--report=invalid', '--report-audience=executive', '--report-audience=internal'],
  ['captures/edge.cfg', '--report=invalid', '--disable', '--report-audience=executive'],
  ['captures/edge.cfg', '--report=invalid', '--ast'],
  ['captures/edge.cfg', '--report=invalid', '--compare', 'captures/branch.cfg'],
  ['-D', 'captures', '--report=invalid', '--changed-only'],
  ['--list-rules', '--report=invalid'],
  ['--list-vendors', '--report=invalid'],
  ['--list-categories', '--report=invalid'],
  ['--report=invalid', 'version'],
  ['sanitize', 'captures/edge.cfg', '--report=invalid'],
  ['--report=invalid'],
].map((args) => [args] as const))('rejects incompatible or invalid report arguments %j', (args) => {
  const result = run(args);
  expect(result.code).toBe(2);
  expect(result.stdout).toBe('');
  expect(existsSync(join(root, 'invalid'))).toBe(false);
});

test('respects the argument terminator when a capture uses a report flag as its name', () => {
  writeFileSync(join(root, '--report'), config);
  const result = run(['--fail-on=never', '--', '--report']);
  expect(result.code).toBe(0);
  expect(JSON.parse(result.stdout).results).toBeArray();
});

test.each([String.raw`\\sf-report.invalid\share`, '//sf-report.invalid/share'])(
  'rejects the UNC report directory %s before scanning',
  (destination) => {
    const result = run(['captures/edge.cfg', '--report', destination]);
    expect(result.code).toBe(2);
    expect(result.stdout).toBe('');
    expect(result.stderr).toContain('UNC paths');
  },
);

test('directory reports include fleet analysis only on request and preserve policy gates and audience boundaries', () => {
  const input = join(root, 'fleet');
  mkdirSync(input);
  const devices = ['alpha', 'beta', 'gamma'].map((deviceId, i) => {
    const path = 'capture-' + i + '.cfg';
    writeFileSync(join(input, path), [
      'version 17.9', 'hostname Edge-' + deviceId, 'ntp server 192.0.2.' + (i === 2 ? '7' : '9'),
      'line vty 0 4', ' transport input ssh', 'line vty 5 15', ' access-class PRIVATE-ACL in', '!', 'end',
    ].join('\n'));
    return { deviceId, path, peerGroup: 'Confidential campus' };
  });
  writeFileSync(join(root, 'private-fleet.json'), JSON.stringify({ devices }));
  writeFileSync(join(root, 'intent.json'), JSON.stringify({ version: 1, vendor: 'cisco-ios', expected: { ntp: ['192.0.2.7'] } }));
  const args = ['-D', 'fleet', '--inventory', 'private-fleet.json', '-v', 'cisco-ios', '--quiet', '--fail-on', 'never'];
  for (const audience of ['internal', 'anonymised', 'executive']) {
    const result = run([...args, '--consistency-policy', 'intent.json', '--report', audience + '-fleet',
      '--report-format', 'html,xlsx', '--report-audience', audience]);
    expect(result.code).toBe(1);
    const output = JSON.parse(result.stdout);
    expect(output.consistencyPolicy.mismatches).toHaveLength(2);
    const folder = join(root, audience + '-fleet');
    const html = readFileSync(join(folder, 'assessment.html'), 'utf8');
    const workbook = readFileSync(join(folder, 'assessment.xlsx'));
    expect(workbook.subarray(0, 2).toString()).toBe('PK');
    expect(html).toMatch(/fleet (summary|consistency)|configuration consistency/i);
    if (audience === 'internal') {
      for (const value of ['Confidential campus', 'Edge-alpha', 'Inventory ID · alpha', 'capture-2.cfg', 'PRIVATE-ACL', '192.0.2.7',
        'Missing inbound ACL', 'Undefined ACL', 'CISCO-REF-001']) expect(html).toContain(value);
      expect(html).not.toContain(root);
    } else {
      expect(html).not.toMatch(/Confidential campus|capture-2\.cfg|PRIVATE-ACL|192\.0\.2|>alpha<|Edge-alpha|Inventory ID · alpha/);
    }
  }
  const ordinary = run([...args, '--report', 'no-fleet']);
  expect(ordinary.code).toBe(0);
  expect(readFileSync(join(root, 'no-fleet/assessment.html'), 'utf8')).not.toMatch(/fleet summary|configuration consistency/i);
  const advisory = run([...args, '--consistency', '--report', 'advisory-fleet']);
  expect(advisory.code).toBe(0);
  expect(readFileSync(join(root, 'advisory-fleet/assessment.html'), 'utf8')).toContain('Missing inbound ACL');

  const complete = run([...args, '--report', 'complete-fleet', '--report-scope=complete']);
  expect(complete).toEqual(ordinary);
  expect(html('complete-fleet')).toContain('CISCO-REF-001');
  expect(html('complete-fleet')).toContain('Confidential campus');

  const security = run([...args, '--consistency-policy', 'intent.json', '--report', 'security-only',
    '--report-scope', 'security']);
  const gated = run([...args, '--consistency-policy', 'intent.json']);
  expect(security).toEqual(gated);
  expect(security.code).toBe(1);
  expect(html('security-only')).toContain('CISCO-REF-001');
  expect(html('security-only')).not.toMatch(/fleet summary|configuration consistency|Confidential campus/i);

  const standalone = run([...args, '--report', 'consistency-only', '--report-scope', 'consistency',
    '--report-audience', 'anonymised', '--report-format', 'html,xlsx']);
  expect(standalone).toEqual(ordinary);
  expect(html('consistency-only')).toContain('<title>SentriFlow Fleet Consistency Report</title>');
  expect(html('consistency-only')).not.toMatch(/CISCO-REF-001|Confidential campus|capture-2\.cfg|PRIVATE-ACL|192\.0\.2|Edge-alpha/);
  const workbook = readFileSync(join(root, 'consistency-only/assessment.xlsx'));
  expect(workbook.subarray(0, 2).toString()).toBe('PK');
  expect(workbook.includes('xl/worksheets/sheet4.xml')).toBe(true);
  expect(workbook.includes('xl/worksheets/sheet5.xml')).toBe(false);
}, 30000);

test.skipIf(process.platform === 'win32')('joins fleet evidence to its canonical capture when a symlink target shares a basename', () => {
  const scanRoot = join(root, 'linked-fleet');
  const outside = join(root, 'outside-linked-fleet');
  mkdirSync(scanRoot);
  mkdirSync(outside);
  writeFileSync(join(scanRoot, 'edge.cfg'), 'version 17.9\nhostname Direct-edge\nntp server 192.0.2.9\nend\n');
  writeFileSync(join(outside, 'edge.cfg'), 'version 17.9\nhostname Linked-edge\nip http server\n!\nntp server 192.0.2.7\nend\n');
  symlinkSync('../outside-linked-fleet/edge.cfg', join(scanRoot, 'alias.cfg'));

  const args = ['-D', 'linked-fleet', '--consistency', '-v', 'cisco-ios', '--fail-on', 'never'];
  expect(run([...args, '--report', 'linked-fleet-internal']).code).toBe(0);
  const internal = html('linked-fleet-internal');
  const directPath = internal.match(/Direct-edge<span class="meta">(edge\.cfg(?: \(2\))?)<\/span><span class="meta">Source line 3<\/span>/)?.[1];
  const linkedPath = internal.match(/Linked-edge<span class="meta">(edge\.cfg(?: \(2\))?)<\/span><span class="meta">Source line 5<\/span>/)?.[1];
  expect(new Set([directPath, linkedPath])).toEqual(new Set(['edge.cfg', 'edge.cfg (2)']));
  expect(internal).toContain('<strong>edge.cfg</strong>');
  expect(internal).toContain('<strong>edge.cfg (2)</strong>');
  expect(internal).not.toContain('../outside-linked-fleet');

  expect(run([...args, '--report', 'linked-fleet-anonymised', '--report-audience', 'anonymised']).code).toBe(0);
  const anonymised = html('linked-fleet-anonymised');
  const httpFinding = anonymised.match(/<tr[^>]*>(?:(?!<\/tr>)[\s\S])*?NET-MGMT-005(?:(?!<\/tr>)[\s\S])*?<\/tr>/)?.[0];
  const linkedDevice = httpFinding?.match(/<a href="#device-\d+">(D\d+)<\/a>/)?.[1];
  expect(linkedDevice).toMatch(/^D\d+$/);
  expect(anonymised).toContain(`<li>${linkedDevice}<span class="meta">Source line 5</span></li>`);
  expect(anonymised).not.toMatch(/<li>F\d+|Linked-edge|Direct-edge|outside-linked-fleet|edge\.cfg/);
}, 30000);

test('publishes a restricted fleet report for an incomplete version 2 policy', () => {
  const folder = join(root, 'peer-policy-captures');
  mkdirSync(folder);
  writeFileSync(join(folder, 'peer-hidden.cfg'), 'version 17.9\nhostname private-campus-01\nntp server 192.0.2.32\nend\n');
  writeFileSync(join(root, 'peer-report-inventory.json'), JSON.stringify({ devices: [
    { path: 'peer-hidden.cfg', deviceId: 'private-inventory-id', site: 'private-campus' },
  ] }));
  writeFileSync(join(root, 'peer-report-policy.json'), JSON.stringify({
    version: 2, grouping: { by: 'site' }, platforms: {
      'cisco-ios': { expected: { ntp: [] }, groups: {
        'private-campus': { ntp: ['192.0.2.32'] },
        'private-absent': { ntp: ['192.0.2.99'] },
      } },
    },
  }));
  const result = run([
    '-D', 'peer-policy-captures', '-v', 'cisco-ios', '--quiet', '--fail-on', 'never',
    '--inventory', 'peer-report-inventory.json', '--consistency-policy', 'peer-report-policy.json',
    '--report', 'peer-policy-report', '--report-scope', 'consistency', '--report-audience', 'anonymised',
  ]);
  expect(result.code).toBe(2);
  expect(JSON.parse(result.stdout).consistencyPolicy).toMatchObject({
    status: 'incomplete', mismatches: [],
    unassessed: [{ vendor: 'cisco-ios', group: 'private-absent' }],
  });
  const report = html('peer-policy-report');
  expect(report).toContain('Grouped by site');
  expect(report).toContain('Group override');
  expect(report).toContain('No eligible group');
  expect(report).not.toMatch(/private-campus|private-absent|peer-hidden|private-inventory-id|192\.0\.2/);
}, 30000);

test('publishes hierarchy expectation scope without exposing member labels or endpoints', () => {
  const folder = join(root, 'hierarchy-captures');
  mkdirSync(folder);
  const vendor = 'cisco-ios';
  const site = 'private-hierarchy-site';
  const role = 'private-hierarchy-role';
  const path = 'private-hierarchy-path.cfg';
  writeFileSync(join(folder, path), 'version 17.9\nhostname private-hierarchy-host\nntp server 192.0.2.32\nend\n');
  writeFileSync(join(root, 'hierarchy-report-policy.json'), JSON.stringify({
    version: 3, members: [{ vendor, site, role, path }], rules: [
      { expected: { ntp: ['192.0.2.24'] } },
      { vendor, site, role, expected: { ntp: ['192.0.2.32'] } },
    ],
  }));
  const result = run([
    '-D', 'hierarchy-captures', '--quiet', '--fail-on', 'never', '--consistency-policy', 'hierarchy-report-policy.json',
    '--report', 'hierarchy-policy-report', '--report-scope', 'consistency', '--report-audience', 'anonymised',
  ]);
  expect(result.code, result.stderr).toBe(0);
  const report = html('hierarchy-policy-report');
  expect(report).toContain('1 of 1 policy member targeted');
  expect(report).toContain('Device requirements');
  expect(report).toContain('<span class="meta">Role</span>');
  expect(report).not.toMatch(/private-hierarchy|192\.0\.2\./);
}, 30000);
