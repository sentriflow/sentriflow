// packages/core/test/secret-index-work.test.ts
//
// The work of building a document's secret index, counted (no clock): the walk reads each statement's id once,
// a section header with no secret hint is not split into words, and the walk grows linearly in the statements,
// also below nested `community` sections. Masking is security behaviour: each test also checks what the walk
// reads, so a cheaper walk that reads less is caught.

import { describe, expect, test } from 'bun:test';
import type { ConfigDocument } from '../src';
import { SecretLines } from '../src/engine/secrets/secretIndex';
import { tokenize } from '../src/engine/secrets/tokens';
import { K1, parsedDocument } from './helpers/every-path';
import { countBuiltinWork, expectLinearWork } from './helpers/work-counter';

/** `n` Junos statements, brace layout, with a secret in every block (an OSPF key, an SNMP community, a user's password). */
const junos = (n: number): string => {
  const out: string[] = ['system {', '    host-name example-r1;'];
  for (let i = 0; out.length < n; i++) {
    out.push(`    login {`, `        user u${i} {`, `            authentication {`, `                plain-text-password-value "${K1}${i}";`, `            }`, `        }`, `    }`);
  }
  out.push('}', 'protocols {', '    ospf {', '        area 0.0.0.0 {');
  for (let i = 0; i < n / 8; i++) {
    out.push(`            interface ge-0/0/${i} {`, `                authentication {`, `                    md5 1 key "${K1}${i}";`, `                }`, `            }`);
  }
  out.push('        }', '    }', '}', 'snmp {');
  for (let i = 0; i < n / 8; i++) out.push(`    community "${K1}${i}" {`, '        authorization read-only;', '    }');
  out.push('}');
  return `${out.join('\n')}\n`;
};

/** About `n` IOS statements with secrets: users, key chains, and interfaces with an HSRP key and an OSPF key. */
const ios = (n: number): string => {
  const out: string[] = ['hostname example-r1'];
  for (let i = 0; out.length < n; i++) {
    out.push(`username user${i} privilege 15 secret 9 ${K1}${i}`);
    out.push(`key chain example-kc${i}`, ' key 1', `  key-string ${K1}${i}`);
    out.push(`interface GigabitEthernet1/${i}`, ` description uplink ${i}`, ` standby 1 authentication md5 key-string ${K1}${i}`, ` ip ospf message-digest-key 1 md5 ${K1}${i}`);
  }
  return `${out.slice(0, n).join('\n')}\n`;
};

/**
 * `depth` routing-policy `community` sections, each inside the one before, with `leaves` member lines in the
 * deepest: no access statement and no secret, so none of them is an SNMP community.
 */
const nestedCommunities = (depth: number, leaves: number): string => {
  const out: string[] = ['policy-options {'];
  for (let d = 0; d < depth; d++) out.push(`${'    '.repeat(d + 1)}community example-c${d} {`);
  for (let k = 0; k < leaves; k++) out.push(`${'    '.repeat(depth + 1)}members 64500:${k};`);
  for (let d = depth - 1; d >= 0; d--) out.push(`${'    '.repeat(d + 1)}}`);
  out.push('}');
  return `${out.join('\n')}\n`;
};

/** The work of building the walk of `doc` (its nodes and scopes); `doc` is parsed before. */
const walkWork = (doc: ConfigDocument): number => countBuiltinWork(() => SecretLines.of(doc).nodes).work;

describe('the work of building the secret index', () => {
  test('building the index is linear in the statements', () => {
    const doc = parsedDocument('juniper-junos', junos(400));
    const lines = SecretLines.of(doc);
    // what is counted reads the secrets: the password line is in a section, the community line in SNMP
    const password = (doc.text ?? '').split('\n').findIndex((line) => line.includes('plain-text-password-value'));
    const community = (doc.text ?? '').split('\n').findIndex((line) => line.includes('community "'));
    expect(lines.lineContext(password).nested).toBe(true);
    expect(lines.lineContext(community).snmp).toBe(true);
    expectLinearWork((n) => {
      const one = parsedDocument('juniper-junos', junos(n));
      const count = (one.text ?? '').split('\n').length;
      return countBuiltinWork(() => {
        const walk = SecretLines.of(one);
        for (let line = 0; line < count; line++) walk.lineContext(line);
      }).work;
    }, 400);
  });

  test('the walk reads each statement id once', () => {
    const doc = parsedDocument('cisco-ios', ios(1000));
    const work = walkWork(doc);
    const nodes = SecretLines.of(doc).nodes.filter((node) => node.type !== 'virtual_root');
    expect(nodes.length).toBeGreaterThanOrEqual(1000);
    const read = countBuiltinWork(() => {
      for (const node of nodes) tokenize(node.id);
    }).work;
    expect(work, `walk ${work} against one tokenize of every id ${read}`).toBeLessThanOrEqual(1.1 * read);
    // the walk still reads the keys: the `key 1` section's key line and the interface lines are nested
    const keyString = (doc.text ?? '').split('\n').findIndex((line) => line.startsWith('  key-string'));
    expect(SecretLines.of(doc).lineContext(keyString).nested).toBe(true);
  });

  test('a section header whose hint a quote or a letter of another script hides is still read', () => {
    // `se"cr"et` reads as `secret`, and the Kelvin sign lowers to `k` (`Key`): both are bare secret keywords,
    // so the line below each is all part of its value
    for (const header of ['se"cr"et', '\u212Aey']) {
      const doc = parsedDocument('juniper-junos', `system {\n    ${header} {\n        ${K1};\n    }\n}\n`);
      expect({ header, context: SecretLines.of(doc).lineContext(2) }).toEqual({ header, context: { nested: true, whole: true } });
    }
  });

  test('a section header in SNMP is read with no secret hint', () => {
    // `set name <v>` holds a value in SNMP only, and has no secret hint: the statement cut from its own line
    // belongs to that value
    const doc = parsedDocument('juniper-junos', 'snmp {\n    set name example-c1 { authorization read-only; }\n}\n');
    const lines = SecretLines.of(doc);
    const child = lines.nodes.find((node) => node.id.startsWith('authorization'));
    expect(child?.loc?.startLine).toBe(1);
    expect(child && lines.scopeOf(child)).toMatchObject({ snmp: true, whole: true });
  });

  test('a bare section with many detached blocks preserves scope and linear work', () => {
    const docAt = (n: number): ConfigDocument => {
      const out = ['system {', '    secret {'];
      for (let i = 0; i < n; i++) out.push('        inactive: example-block {', `            ${K1}${i};`, '        }');
      return parsedDocument('juniper-junos', [...out, '    }', '}'].join('\n'));
    };
    const doc = docAt(32);
    const walk = SecretLines.of(doc);
    expect(doc.inactive).toHaveLength(32);
    expect(walk.lineContext(2)).toEqual({ nested: true, whole: true });
    expect(walk.lineContext(3)).toEqual({ nested: true, whole: true });
    expect(walk.lineContext(95)).toEqual({ nested: true, whole: true });
    expectLinearWork((n) => walkWork(docAt(n)), 32);
  });

  test('nested routing-policy communities are read in time linear in their lines', () => {
    const doc = parsedDocument('juniper-junos', nestedCommunities(50, 200));
    // none is an SNMP community: the member lines keep no SNMP context
    expect(SecretLines.of(doc).lineContext(51).snmp).toBeUndefined();
    // depth and member lines grow together: a section that read every line below it for each section over it
    // would cost depth times lines
    expectLinearWork((n) => walkWork(parsedDocument('juniper-junos', nestedCommunities(n, 20 * n))), 10);
  });
});
