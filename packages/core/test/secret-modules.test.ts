import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import * as core from '../src/index';
import * as contexts from '../src/engine/secrets/contexts';
import * as keywords from '../src/engine/secrets/keywords';
import * as project from '../src/engine/secrets/project';
import * as results from '../src/engine/secrets/results';
import * as secretIndex from '../src/engine/secrets/secretIndex';
import * as spans from '../src/engine/secrets/spans';
import * as tokens from '../src/engine/secrets/tokens';

const ENGINE = join(import.meta.dir, '..', 'src', 'engine');
const ROLES: Record<string, Record<string, unknown>> = { tokens, keywords, spans, contexts, project, results, secretIndex };

describe('the masking module is split by role', () => {
  test('engine/secretMask.ts is absent', () => {
    expect(existsSync(join(ENGINE, 'secretMask.ts'))).toBe(false);
  });

  test('each module exports its role\'s names', () => {
    const expected: Record<string, string[]> = {
      tokens: ['tokenize', 'tokenizeOpeningEveryQuote', 'hasQuoteInWord'],
      keywords: ['isKeyword', 'ROUTEROS_VERBS', 'BLOBS', 'SKIP_ALWAYS', 'STORAGE_WORDS'],
      spans: ['secretSpans', 'BOTH_READINGS', 'LEXER_READING', 'EVERY_QUOTE_READING', 'findValues'],
      contexts: ['walkSecretScopes', 'lineSecretContexts', 'nestedSecretLines'],
      project: ['SECRET_MASK', 'maskSecretText', 'maskSecretWords', 'maskSecretParams', 'secretValueOffset', 'isBlobText'],
      results: ['unmaskedMessageOf', 'maskError'],
      secretIndex: ['SecretIndex', 'secretsOf'],
    };
    for (const [role, names] of Object.entries(expected)) {
      for (const name of names) expect(name in (ROLES[role] ?? {})).toBe(true);
    }
  });

  test('no module imports another in a cycle', () => {
    const graph = new Map<string, string[]>();
    for (const role of Object.keys(ROLES)) {
      const source = readFileSync(join(ENGINE, 'secrets', `${role}.ts`), 'utf8');
      graph.set(role, [...source.matchAll(/from '\.\/(\w+)'/g)].map((m) => m[1] ?? ''));
    }
    const state = new Map<string, 'open' | 'done'>();
    const visit = (role: string): void => {
      expect(state.get(role)).not.toBe('open');
      if (state.get(role) === 'done') return;
      state.set(role, 'open');
      for (const next of graph.get(role) ?? []) visit(next);
      state.set(role, 'done');
    };
    for (const role of graph.keys()) visit(role);
  });
});

describe('the public masking exports are unchanged', () => {
  test('the package exports the masking names, the same functions as the modules', () => {
    expect(core.SECRET_MASK).toBe(project.SECRET_MASK);
    expect(core.maskSecretText).toBe(project.maskSecretText);
    expect(core.maskSecretWords).toBe(project.maskSecretWords);
    expect(core.maskSecretParams).toBe(project.maskSecretParams);
    expect(core.secretValueOffset).toBe(project.secretValueOffset);
    for (const name of ['SECRET_MASK', 'maskSecretParams', 'maskSecretText', 'maskSecretWords', 'secretValueOffset']) {
      expect(name in core).toBe(true);
    }
  });
});
