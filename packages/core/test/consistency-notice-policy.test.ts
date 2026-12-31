import { expect, test } from 'bun:test';
import {
  analyzeConsistency, analyzeNoticeVariants, analyzePeerPolicy, assertValidPolicy, buildPolicyImpact,
  compileHierarchy, ConsistencyPolicyError, evaluateConsistencyPolicy, evaluatePeerPolicy, expectedNoticeModes,
  extractConsistency, getVendor, noticeKeysFor, noticeModes, parseConsistencyPolicy, parseNoticeTemplate, parsePeerPolicy,
  parsePolicyDocument, referencedNoticeTemplates, scan, serializePolicyDocument, validatePolicy,
  type ConsistencyPolicy, type HierarchyPolicy, type NoticeTemplate, type PeerPolicy,
} from '../src';

const vendor = 'cisco-ios';
const name = 'PrivateLabel v2';
const hostname = 'PrivateHost';
const text = 'PrivateNotice ' + hostname + '\nSite: SecretSite';
const keys = noticeKeysFor(text, hostname);
const exact = { name, fingerprint: keys.exact };
const approved = { name, fingerprint: keys['hostname+fields'], text, hostname };
const expected = { loginBanner: [approved.fingerprint] };
const member = { vendor, site: 'lab', role: 'edge', path: 'a.cfg' } as const;
const v1: ConsistencyPolicy = { version: 1, vendor, expected, noticeTemplates: [approved] };
const v2: PeerPolicy = {
  version: 2, grouping: { by: 'platform' }, noticeTemplates: [approved, exact],
  platforms: { [vendor]: { expected: { loginBanner: [keys.exact] }, groups: { selection: expected } } },
};
const v3: HierarchyPolicy = {
  version: 3, members: [member], noticeTemplates: [approved, exact],
  rules: [{ expected, enforced: ['loginBanner'] }, { vendor, expected: { loginBanner: [keys.exact] } }],
};
const privateValues = /PrivateLabel|PrivateHost|PrivateNotice|SecretSite|noticeTemplates/;

function capture(id: string, wording: string, host?: string) {
  const source = ['version 17.9', host && 'hostname ' + host, 'banner login ^C', wording, '^C', 'end'].filter(Boolean).join('\n');
  const { document } = scan(source, { vendor: getVendor(vendor), rules: { forVendor: () => [] } });
  return { vendor, path: id, deviceId: id, profile: extractConsistency(document!, vendor)! };
}

test.each([...noticeModes])('validates %s using normalized text and the entire mode-qualified fingerprint', mode => {
  const fingerprint = keys[mode];
  const host = mode.includes('hostname') ? { hostname } : {};
  const entry = { name, fingerprint, text, ...host };
  const input = { ...entry, name: '  ' + name + ' ', text: '\r\n' + text.replace('\n', '  \r\n') + '\t\r\n' };
  const policy = parseConsistencyPolicy(JSON.stringify({
    ...v1, expected: { loginBanner: [fingerprint] }, noticeTemplates: [input],
  }));
  expect(policy.noticeTemplates).toEqual([entry]);
  expect(parseNoticeTemplate({ name, fingerprint })).toEqual({ name, fingerprint });
  expect(() => parseNoticeTemplate({ ...input, text: text + '!' })).toThrow(ConsistencyPolicyError);
  expect(() => parseNoticeTemplate({ ...input, fingerprint: fingerprint.slice(0, -1) +
    (fingerprint.endsWith('0') ? '1' : '0') })).toThrow(ConsistencyPolicyError);
});

test('hostname comparisons preserve literal tokens when a reliable hostname is absent', () => {
  const device = capture('x', 'Read this banner');
  const fingerprint = device.profile.loginBanner!.noticeKeys!.hostname!;
  const template = { name, fingerprint, text: 'Read this banner' };
  expect(parseNoticeTemplate(template)).toEqual(template);
  expect(analyzeNoticeVariants([device], 'loginBanner', 'hostname')).toMatchObject({
    compared: 1, variants: [{ values: [fingerprint], devices: [{ deviceId: 'x', lines: [2] }] }],
  });
  expect(() => parseNoticeTemplate({ name, fingerprint: approved.fingerprint, text })).toThrow(ConsistencyPolicyError);
});

test('only intentional policy serialization contains private metadata, including blocked rules and defaults', () => {
  const device = capture(member.path, 'Different warning', 'router-1');
  for (const source of [v1, v2, v3]) {
    const authored = serializePolicyDocument(source, 2);
    const parsed = parsePolicyDocument(authored);
    expect(parsed.noticeTemplates).toEqual(source.noticeTemplates);
    expect(parsePolicyDocument(serializePolicyDocument(parsed))).toEqual(parsed);
    expect(referencedNoticeTemplates(parsed)).toEqual(source.noticeTemplates!);
    const report = parsed.version === 1
      ? analyzeConsistency([device], { [vendor]: expectedNoticeModes(parsed.expected) })
      : analyzePeerPolicy([device], parsed);
    const check = report.groups[0]!.checks.find(item => item.dimension === 'loginBanner');
    expect(analyzeNoticeVariants([device], 'loginBanner', 'hostname+fields')).toEqual(check!);
    const result = parsed.version === 1 ? evaluateConsistencyPolicy(report, parsed) : evaluatePeerPolicy(report, parsed);
    expect(result).toMatchObject({ status: 'mismatch', mismatches: [{ expected: [approved.fingerprint] }] });
    expect(JSON.stringify([report, result, buildPolicyImpact(report, result), validatePolicy(parsed, report)]))
      .not.toMatch(privateValues);
    expect(parsed.noticeTemplates).toEqual(source.noticeTemplates);
  }
  expect(parsePeerPolicy(JSON.stringify(v3))).toEqual(compileHierarchy(v3));
  expect(referencedNoticeTemplates({ ...v3, rules: v3.rules.slice(0, 1) })).toEqual([approved]);
  expect(referencedNoticeTemplates({ ...v1, expected: { loginBanner: [] } })).toEqual([]);
  expect(referencedNoticeTemplates({ ...v1, expected: { motdBanner: [keys.exact] } }, [approved, exact])).toEqual([exact]);
});

test('keeps policies without metadata compatible and does not infer names or captured wording', () => {
  for (const source of [v1, v2, v3]) {
    const { noticeTemplates: _omitted, ...plain } = source;
    const policy = parsePolicyDocument(JSON.stringify(plain));
    expect(policy).not.toHaveProperty('noticeTemplates');
    expect(JSON.parse(serializePolicyDocument(policy))).toEqual(plain);
  }
});

test('rejects malformed metadata, orphaned entries and unsafe names without echoing values', () => {
  const invalid: unknown[] = [null, {}, 0, [null], [approved, { ...approved, name: 'Other' }], [exact],
    Array(1025).fill(exact), [{ ...approved, unknown: 'PrivateNotice' }], [{ ...approved, fingerprint: 1 }],
    [{ ...approved, fingerprint: 'PrivateNotice' }], [{ ...approved, hostname: 'wrong' }], [{ ...approved, hostname: 'a b' }],
    [{ ...approved, hostname: null }], [{ ...approved, text: undefined }], [{ ...exact, hostname, text }],
    ...[null, 42, '', ' ', 'a'.repeat(81), 'a\nb', 'a\x7f', 'a\u200fb', 'a\u202eb', 'a\u2028b', 'a\ud800'].map(name => [{ ...approved, name }]),
    ...[null, 42, ' ', 'x'.repeat(65537), 'PrivateNotice\u202d', '\ud800'].map(text => [{ ...approved, text }]),
  ];
  for (const noticeTemplates of invalid) {
    try {
      parsePolicyDocument(JSON.stringify({ ...v1, noticeTemplates }));
      throw new Error('Unexpected acceptance');
    } catch (error) {
      expect(error).toBeInstanceOf(ConsistencyPolicyError);
      expect(String(error)).not.toMatch(/PrivateLabel|PrivateHost|PrivateNotice|SecretSite/);
    }
  }
  const badDraft = { ...v1, noticeTemplates: [{ ...approved, text: 'edited ' + text }] };
  expect(validatePolicy(badDraft)).toMatchObject([{ severity: 'error', code: 'invalid-notice-template' }]);
  expect(JSON.stringify(validatePolicy(badDraft))).not.toMatch(privateValues);
  expect(() => assertValidPolicy(badDraft)).toThrow(ConsistencyPolicyError);
  for (const source of [v1, v2, v3]) {
    const duplicate = JSON.stringify(source).replace('"text":', '"t\\u0065xt":"PrivateNotice","text":');
    expect(() => parsePolicyDocument(duplicate)).toThrow('object keys must be unique');
    const orphan = { name, fingerprint: keys.fields };
    expect(() => parsePolicyDocument(JSON.stringify({ ...source, noticeTemplates: [orphan] }))).toThrow('declared');
  }
});

test('limits the total template body size across otherwise valid entries', () => {
  const noticeTemplates: NoticeTemplate[] = Array.from({ length: 17 }, (_, i) => {
    const text = String(i).padStart(65536, 'X');
    return { name, text, fingerprint: noticeKeysFor(text).exact };
  });
  expect(() => parsePolicyDocument(JSON.stringify({ ...v1, noticeTemplates }))).toThrow('Combined notice text');
});
