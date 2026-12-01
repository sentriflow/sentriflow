/**
 * scripts/bump-version.mjs (gecko#66, ADR 0009): sets package versions without
 * touching anything else in the file, and pins the action's CLI version at
 * final releases only.
 */
import { describe, it, expect } from 'bun:test';
import { setPackageVersion, setActionVersionDefault } from '../../scripts/bump-version.mjs';

const pkgCrlf = ['{', '  "name": "@sentriflow/x",', '  "version": "0.5.1",', '  "engines": {', '    "version": "keep"', '  }', '}', ''].join(
  '\r\n'
);

const action = [
  'inputs:',
  '  format:',
  "    default: 'sarif'",
  '  version:',
  "    description: 'Version of @sentriflow/cli to run.'",
  '    required: false',
  '    # comment',
  "    default: 'latest'",
  '  config:',
  "    default: ''",
  '',
].join('\n');

describe('bump-version', () => {
  it('changes only the top-level version and keeps CRLF line endings', () => {
    const out = setPackageVersion(pkgCrlf, '0.6.0-rc.1');
    expect(out).toBe(pkgCrlf.replace('"version": "0.5.1"', '"version": "0.6.0-rc.1"'));
    expect(out).toContain('"version": "keep"');
  });

  it('throws when the package has no top-level version', () => {
    expect(() => setPackageVersion('{\n  "name": "x"\n}\n', '1.0.0')).toThrow();
  });

  it('pins the action version input default and nothing else', () => {
    const out = setActionVersionDefault(action, '0.6.0');
    expect(out).toBe(action.replace("default: 'latest'", "default: '0.6.0'"));
    expect(out).toContain("default: 'sarif'");
  });

  it('keeps CRLF in action.yml', () => {
    const crlf = action.replace(/\n/g, '\r\n');
    expect(setActionVersionDefault(crlf, '0.6.0')).toBe(crlf.replace("default: 'latest'", "default: '0.6.0'"));
  });
});
