// packages/core/test/every-path.test.ts
//
// The helper that reads a configuration on every masking path of the engine (helpers/every-path.ts):
// how it judges a reveal, and that it reads every source line, a CR LF line as the line without its CR.

import { describe, expect, test } from 'bun:test';
import type { ConfigNode } from '../src';
import { type CorePath, K1, K2, D1, coreOutputs, expectHiddenEverywhere, lineContextsOf, parsedDocument, revealsIn } from './helpers/every-path';

const PATHS: readonly CorePath[] = ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'];
const EMPTY: Record<CorePath, string> = { T: '', W: '', S: '', O: '', L: '', M: '', N: '', Z0: '', Z1: '' };

describe('reveals', () => {
  test('revealsIn finds a secret and a nine-character run of it', () => {
    expect(revealsIn({ ...EMPTY, T: 'x Example-Zt4Rw8Kp', W: 'y mple-Zt4Rw8' }, [K2])).toEqual(['T:Example-Zt4Rw8Kp', 'W:Example-Zt4Rw8Kp']);
  });

  test('a run shorter than nine characters is no reveal', () => {
    expect(revealsIn({ ...EMPTY, T: 'Zt4Rw8Kp' }, [K2])).toEqual([]);
  });

  test('the keys are long enough to be judged by their runs', () => {
    for (const key of [K1, K2, D1]) expect(key.length).toBeGreaterThanOrEqual(9);
    expect(D1).toMatch(/^\d{11}$/);
    expect(K1).toBe(K1.toLowerCase());
  });
});

describe('every path', () => {
  test('coreOutputs gives every path for every source line', () => {
    // the middle line runs on from the first: no node starts on it
    const text = 'banner motd ^C\nhello\n^C';
    const outputs = coreOutputs('cisco-ios', text);
    expect(Object.keys(outputs).sort()).toEqual([...PATHS].sort());
    expect(outputs.T.split('\n')).toHaveLength(3);
    expect(outputs.L.split('\n')).toHaveLength(3);
    const doc = parsedDocument('cisco-ios', text);
    // the case reads a line no node starts on: no node of the tree starts on line 1
    const starts: number[] = [];
    const visit = (node: ConfigNode): void => {
      if (node.loc) starts.push(node.loc.startLine);
      node.children.forEach(visit);
    };
    doc.roots.forEach(visit);
    expect(starts.length).toBeGreaterThan(0);
    expect(starts).not.toContain(1);
    const contexts = lineContextsOf(doc);
    expect([...contexts.keys()]).toEqual([0, 1, 2]);
  });

  test('a line ending in CR LF reads as the line without it', () => {
    expect(coreOutputs('cisco-ios', 'hostname r1\r\nhostname r2')).toEqual(coreOutputs('cisco-ios', 'hostname r1\nhostname r2'));
  });

  test('a secret masked on every path, and a default community shown', () => {
    expectHiddenEverywhere('cisco-ios', `username admin password 0 ${K2}\nsnmp-server community public RO`, [K2], ['public']);
  });
});
