import { describe, expect, test } from 'bun:test';
import { redactPath, redactPaths } from '../src/errorText';

describe('redactPaths', () => {
  test('reduces a quoted path with spaces to its file name', () => {
    expect(redactPaths("ENOENT: no such file or directory, open '/home/John Doe/secret proj/plug.js'")).toBe(
      "ENOENT: no such file or directory, open 'plug.js'"
    );
    expect(redactPaths('Cannot find module "C:\\Users\\John Doe\\proj\\plug.js"')).toBe(
      'Cannot find module "plug.js"'
    );
    expect(redactPaths("open '/Users/alice/Library/Application Support/x/plug.js' failed")).toBe(
      "open 'plug.js' failed"
    );
  });

  test('reduces paths with non-ASCII segments', () => {
    expect(redactPaths('cannot read /home/alice/плагин/plug.js')).toBe('cannot read plug.js');
    expect(redactPaths('cannot read /home/алиса/x/плагин.js now')).toBe('cannot read плагин.js now');
  });

  test('reduces a path right after a colon', () => {
    expect(redactPaths('ENOENT:/home/alice/proj/plug.js')).toBe('ENOENT:plug.js');
  });

  test('leaves URLs, relative paths and words alone', () => {
    const kept = [
      'see https://example.com/docs/plugins/index.html',
      "open 'https://example.com/a/b.js'",
      'in ./lib/x/plug.js and ../a/b.js',
      'under ~/work/x/plug.js',
      'плагин/x/y.js is relative',
      'a/b or c',
    ];
    for (const text of kept) expect(redactPaths(text)).toBe(text);
  });

  test('keeps file URLs and plain absolute paths working', () => {
    expect(redactPaths('load file:///home/alice/x/plug.mjs failed')).toBe('load plug.mjs failed');
    expect(redactPaths('cannot read /home/u/x/pack.js')).toBe('cannot read pack.js');
    expect(redactPaths('C:\\Users\\alice\\plug.js missing')).toBe('plug.js missing');
  });
});

describe('redactPath', () => {
  test('reduces a whole absolute path, spaces included, to its file name', () => {
    expect(redactPath('/home/John Doe/secret proj/plug.js')).toBe('plug.js');
    expect(redactPath('C:\\Users\\John Doe\\plug.js')).toBe('plug.js');
  });

  test('leaves relative specifiers and package names alone', () => {
    expect(redactPath('./plug/p.mjs')).toBe('./plug/p.mjs');
    expect(redactPath('@acme/plugin')).toBe('@acme/plugin');
  });
});
