// packages/vscode/test/rules-schema.test.ts
//
// The bundled JSON rules schema must match the core schema, so the editor
// validates rule files the same way the CLI does (gecko#63).

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join as pathJoin } from 'path';

describe('bundled JSON rules schema', () => {
  test('is identical to the core schema (editor validation matches the CLI)', () => {
    const bundled = readFileSync(pathJoin(import.meta.dir, '..', 'schemas', 'sentriflow-rules.schema.json'), 'utf-8');
    const core = readFileSync(
      pathJoin(import.meta.dir, '..', '..', 'core', 'src', 'json-rules', 'schema.json'),
      'utf-8'
    );
    expect(JSON.parse(bundled)).toEqual(JSON.parse(core));
  });
});
