// packages/core/test/secret-ipsec-netsnmp.test.ts
//
// OSPFv3 IPsec keys after an algorithm (`ipv6 ospf authentication ipsec spi <n> sha1 <v>`, `ospfv3 …`,
// `area <a> …`, and the `encryption ipsec spi <n> esp <cipher> [<size>] <v> <algorithm> <v>` forms), and
// the Net-SNMP forms: a privacy key after `AES-192-C` or `AES-256-C` on `createUser`, the `trapsess`
// keys and community, `def*Passphrase` values, `rocommunity`/`rwcommunity`/`trapcommunity` lines and
// `com2sec` communities. Also `ike-key` and `community-name` after a Junos `inactive:`, `replace:` or
// `protect:` annotation, and two guards: each new word as the value itself, and a keyword after each new
// reading.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { isAlgorithm } from '../src/engine/secrets/keywords';
import { RuleEngine, sanitizeConfig, secretValueOffset, type IRule } from '../src';
import { secretSpans } from '../src/engine/secrets/spans';
import { countBuiltinWork } from './helpers/work-counter';
import { type CorePath, K1, K2, coreOutputs, expectHiddenEverywhere, parsedDocument, revealsIn } from './helpers/every-path';

test('Junos stacked annotations preserve masking of statement values', () => {
  for (const marks of ['inactive: protect:', 'protect: inactive:', 'replace: protect: inactive:']) {
    expectHiddenEverywhere('juniper-junos', `security {\n    ike {\n        ${marks} ike-key ${K1} {\n            pre-shared-key ascii-text ${K2};\n        }\n    }\n}`, [K1, K2]);
    expectHiddenEverywhere('juniper-junos', `snmp {\n    ${marks} community-name ${K1};\n}`, [K1]);
  }
});

describe('OSPFv3 IPsec keys', () => {
  test('an OSPFv3 IPsec key is masked on every path', () => {
    for (const text of [
      `interface Gi1\n ipv6 ospf authentication ipsec spi 500 sha1 ${K1}`,
      `interface Gi1\n ospfv3 authentication ipsec spi 502 sha1 ${K1}`,
      `interface Gi1\n ospfv3 1 authentication ipsec spi 503 sha1 7 ${K1}`,
      `ipv6 router ospf 1\n area 0 authentication ipsec spi 504 sha1 ${K1}`,
      `interface Gi1\n ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128 ${K2} sha1 ${K1}`,
      `interface Gi1\n ospfv3 encryption ipsec spi 507 esp null sha1 ${K1}`,
      `interface Gi1\n ospfv3 encryption ipsec spi 508 esp 3des ${K2} md5 ${K1}`,
      `interface Gi1\n ipv6 ospf encryption ipsec spi 511 esp des 7 ${K2} sha1 0 ${K1}`,
    ]) {
      expectHiddenEverywhere('cisco-ios', text, [K1, K2]);
    }
    expectHiddenEverywhere('cisco-nxos', `interface Ethernet1/1\n  ospfv3 authentication ipsec spi 509 sha1 ${K1}`, [K1]);
  });

  test('the SPI and the algorithm names stay shown', () => {
    const outputs = coreOutputs('cisco-ios', `interface Gi1\n ipv6 ospf authentication ipsec spi 500 sha1 ${K1}`);
    expect(outputs.W.split('\n')[1]).toBe(' ipv6 ospf authentication ipsec spi 500 sha1 ****');
    const esp = coreOutputs('cisco-ios', `interface Gi1\n ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128 ${K2} sha1 ${K1}`);
    expect(esp.W.split('\n')[1]).toBe(' ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128 **** sha1 ****');
  });

  test('numeric ESP slots mask the independent cipher and authentication keys', () => {
    const aes = '12345678901234567890123456789012';
    const des = '1234567890123456';
    const sha = '0123456789abcdef0123456789abcdef01234567';
    const md5 = '91827364509182736450918273645091';
    for (const [vendor, prefix, cipher, sourceKey, auth, authKey] of [
      ['cisco-ios', 'ipv6 ospf', 'aes-cbc 128', aes, 'sha1', sha],
      ['cisco-ios', 'ospfv3 1', 'aes-cbc', `"${aes}"`, 'sha1', sha],
      ['cisco-nxos', 'ospfv3', '3des', des.repeat(3), 'md5', md5],
      ['cisco-ios', 'area 0', 'des 7', des, 'sha1 0', sha],
    ] as const) {
      const head = `${prefix} encryption ipsec spi 506 esp ${cipher}`;
      const source = `${head} ${sourceKey} ${auth} ${authKey}`;
      const output = coreOutputs(vendor, source);
      const maskedKey = sourceKey.startsWith('"') ? '"****"' : '****';
      const expected = `${head} ${maskedKey} ${auth} ****`;
      const first = source.indexOf(sourceKey) + (sourceKey.startsWith('"') ? 1 : 0);
      expect(secretSpans(source).map(({ start, end }) => [start, source.slice(start, end)])).toEqual([
        [first, sourceKey.replaceAll('"', '')], [source.lastIndexOf(authKey), authKey],
      ]);
      for (const path of ['W', 'S', 'L'] as const) expect([path, output[path]]).toEqual([path, expected]);
      expect(revealsIn(output, [sourceKey.replaceAll('"', ''), authKey])).toEqual([]);
    }
  });

  test('numeric ESP slots leave SPI, an AES size and a null cipher as syntax', () => {
    const auth = '0123456789abcdef0123456789abcdef01234567';
    const nullCipher = `ospfv3 encryption ipsec spi 507 esp null sha1 ${auth}`;
    expect(coreOutputs('cisco-ios', nullCipher).W).toBe('ospfv3 encryption ipsec spi 507 esp null sha1 ****');
    const unmatched = 'ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128';
    expect(coreOutputs('cisco-ios', unmatched).W).toBe(unmatched);
  });
});

describe('Net-SNMP forms', () => {
  test('Net-SNMP keys and communities are masked on every path', () => {
    for (const privacy of ['AES-256-C', 'AES-192-C', 'AES256C', 'AES192C']) {
      expectHiddenEverywhere('cumulus-linux', `createUser u1 SHA ${K2} ${privacy} ${K1}`, [K1, K2]);
    }
    expectHiddenEverywhere('cumulus-linux', `trapsess -v 3 -u u1 -a SHA -A ${K1} -x AES -X ${K2} -l authPriv 192.0.2.1`, [K1, K2]);
    expectHiddenEverywhere('cumulus-linux', `trapsess -v 2c -c ${K1} 192.0.2.2`, [K1]);
    for (const keyword of ['defAuthPassphrase', 'defPrivPassphrase', 'defPassphrase']) {
      expectHiddenEverywhere('cumulus-linux', `${keyword} ${K1}`, [K1]);
    }
    for (const text of [
      `rocommunity ${K1} 192.0.2.0/24`,
      `rwcommunity ${K1} default`,
      `rocommunity6 ${K1} 2001:db8::/32`,
      `rwcommunity6 ${K1}`,
      `trapcommunity ${K1}`,
      `com2sec local default ${K1}`,
      `com2sec -Cn ctx1 mynet 192.0.2.0/24 ${K1}`,
      `com2sec6 local default ${K1}`,
    ]) {
      expectHiddenEverywhere('cumulus-linux', text, [K1]);
    }
  });

  test('the trapsess protocols and options stay shown', () => {
    const outputs = coreOutputs('cumulus-linux', `trapsess -v 3 -u u1 -a SHA -A ${K1} -x AES -X ${K2} -l authPriv 192.0.2.1`);
    for (const path of ['W', 'S', 'L'] as const) expect([path, outputs[path]]).toEqual([path, 'trapsess -v 3 -u u1 -a SHA -A **** -x AES -X **** -l authPriv 192.0.2.1']);
    expect(outputs.Z0).toBe('trapsess -v 3 -u u1 -a SHA -A sfsecret-1 -x AES -X sfsecret-2 -l authPriv 192.0.2.1');
  });

  test('trapsess masks separated and attached option values at their original offsets', () => {
    const key = '0123456789abcdef0123456789abcdef';
    for (const [prefix, value, version] of [
      ['-A', K1, '3'], ['-X', K2, '3'], ['-c', K1, '2c'],
      ['-3m', key, '3'], ['-3M', key, '3'], ['-3k', key, '3'], ['-3K', key, '3'],
    ] as const) {
      for (const separator of prefix.startsWith('-3') ? ['', ' ', '='] : ['', ' ']) {
        const source = `trapsess -v ${version} ${prefix}${separator}${value} 192.0.2.1`;
        const masked = `trapsess -v ${version} ${prefix}${separator}**** 192.0.2.1`;
        const outputs = coreOutputs('cumulus-linux', source);
        expect([prefix, separator, revealsIn(outputs, [value])]).toEqual([prefix, separator, []]);
        for (const path of ['W', 'S', 'L'] as const) expect([prefix, separator, path, outputs[path]]).toEqual([prefix, separator, path, masked]);
        const replacement = prefix === '-c' ? 'sfcommunity-1' : 'sfsecret-1';
        for (const path of ['Z0', 'Z1'] as const) expect(outputs[path]).toBe(masked.replace('****', replacement));
      }
    }
  });

  test('a quoted trapsess v3 option keeps its quoting and the key boundaries', () => {
    const source = 'trapsess -v 3 "-3k 0123456789abcdef0123456789abcdef" 192.0.2.1';
    const outputs = coreOutputs('cumulus-linux', source);
    expect(revealsIn(outputs, ['0123456789abcdef0123456789abcdef'])).toEqual([]);
    for (const path of ['W', 'S', 'L'] as const) expect(outputs[path]).toBe('trapsess -v 3 "-3k ****" 192.0.2.1');
    for (const path of ['Z0', 'Z1'] as const) expect(outputs[path]).toBe('trapsess -v 3 "-3k sfsecret-1" 192.0.2.1');
  });

  test('trapsess keeps protocol options and the argument to a non-secret option', () => {
    const source = 'trapsess -v 3 -aSHA -xAES -u -Aexample-user -A';
    const outputs = coreOutputs('cumulus-linux', source);
    for (const path of ['T', 'W', 'S', 'L', 'Z0', 'Z1'] as const) expect(outputs[path]).toBe(source);
  });

  test('a rule masks an attached credential followed by message punctuation', () => {
    const doc = parsedDocument('cumulus-linux', `trapsess -v 3 -A${K1} -X${K2} 192.0.2.1`);
    const rule: IRule = {
      id: 'T-TRAP-MESSAGE',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => ({
        passed: false,
        message: `Replace -A${K1}.`,
        remediation: `Remove -X${K2}!`,
        ruleId: 'T-TRAP-MESSAGE',
        level: 'warning',
        nodeId: node.id,
        loc: node.loc,
      }),
    };
    const finding = new RuleEngine().run(doc, [rule]).find((result) => result.nodeId.startsWith('trapsess '));
    expect(finding?.message).toBe('Replace -A****.');
    expect(finding?.remediation).toBe('Remove -X****!');
  });

  test('trapsess shows default names only in the community option', () => {
    const outputs = coreOutputs('cumulus-linux', 'trapsess -v 2c -cpublic 192.0.2.1');
    for (const path of ['W', 'S', 'L', 'Z0', 'Z1'] as const) expect(outputs[path]).toContain('-cpublic');
    const secret = coreOutputs('cumulus-linux', 'trapsess -v 3 -Apublic 192.0.2.1');
    for (const path of ['W', 'S', 'L'] as const) expect(secret[path]).toBe('trapsess -v 3 -A**** 192.0.2.1');
    expect(revealsIn(secret, ['public'])).toEqual([]);
  });

  test('com2sec masks the community before a comment and still masks the old rightmost field', () => {
    for (const subject of [
      'com2sec local 192.0.2.0/24',
      'com2sec6 -Cn example-context sample 2001:db8::/32',
    ]) {
      const source = `${subject} ${K1} # Example-Tail9`;
      const outputs = coreOutputs('cumulus-linux', source);
      for (const path of ['W', 'S', 'L'] as const) expect(outputs[path]).toBe(`${subject} **** # ****`);
      expect(revealsIn(outputs, [K1, 'Example-Tail9'])).toEqual([]);
    }
  });

  test('trap sinks mask the optional community and preserve the host and port', () => {
    for (const directive of ['trapsink', 'trap2sink', 'informsink']) {
      const host = 'udp:192.0.2.1:162';
      const source = `${directive} ${host} ${K1} 162`;
      const outputs = coreOutputs('cumulus-linux', source);
      for (const path of ['W', 'S', 'L'] as const) expect(outputs[path]).toBe(`${directive} ${host} **** 162`);
      expect(revealsIn(outputs, [K1])).toEqual([]);
      const defaults = coreOutputs('cumulus-linux', `${directive} ${host} private 162`);
      for (const path of ['W', 'S', 'L', 'Z0', 'Z1'] as const) expect(defaults[path]).toContain(' private 162');
      expect(coreOutputs('cumulus-linux', `${directive} ${host}`).S).toBe(`${directive} ${host}`);
      expect(coreOutputs('cumulus-linux', `${directive} ${host} # example-note`).S).toBe(`${directive} ${host} # example-note`);
      const options = `${directive} -s 192.0.2.2 -tag example-tag ${host}`;
      expect(coreOutputs('cumulus-linux', `${options} ${K1} 162`).S).toBe(`${options} **** 162`);
    }
  });

  test('Net-SNMP slots preserve the earlier ambiguous separated option tail', () => {
    const primary = 'example-Key5p8z';
    const middle = 'example-Mid7x2r';
    const tail = 'example-Tail9v4q';
    const source = `trapsess -Aexample-abc' -X ${primary}' "${middle} ${tail}" 192.0.2.1`;
    expectHiddenEverywhere('cumulus-linux', source, [primary, middle, tail]);
  });

  test('Net-SNMP slots preserve the raw range of an escaped-space credential', () => {
    const tail = 'example-Pt9z7k4x';
    const credential = `${K1}\\ ${tail}`;
    const before = 'trapsess -v 3 -A';
    const source = `${before}${credential} -X${K2} 192.0.2.1`;
    const first = secretSpans(source)[0];
    expect([first?.start, first?.end]).toEqual([before.length, before.length + credential.length]);
    const outputs = coreOutputs('cumulus-linux', source);
    expect(revealsIn(outputs, [K1, tail, K2])).toEqual([]);
    expect(outputs.S).toBe('trapsess -v 3 -A**** -X**** 192.0.2.1');
    for (const vendorId of ['cumulus-linux', 'auto']) for (const keepText of [false, true]) {
      const options = { vendorId, keepText };
      const initial = sanitizeConfig(`${source}\r\ninterface eth0\r\n`, options).text;
      expect(initial).not.toContain(tail);
      expect(initial).toContain(' -X');
      expect(sanitizeConfig(initial, options).text).toBe(initial);
    }
  });

  test('Net-SNMP slots consume metadata and context arguments at their own flag', () => {
    const name = 'example-Q7v2m9x';
    const secret = 'example-R9j3k6z';
    const scenarios = [
      `-name -A${name} -v 3`,
      `-tag "-A${name}" -v 3`,
      `-profile '-A${name}' -v 3`,
      `-v 3 -3n -A${name}`,
      `-v 3 "-3n -A${name}"`,
    ];
    for (const args of scenarios) {
      const source = `trapsess ${args} -A${secret} 192.0.2.1`;
      const outputs = coreOutputs('cumulus-linux', source);
      for (const path of ['W', 'S', 'L', 'Z0', 'Z1'] as const) expect([args, path, outputs[path].includes(`-A${name}`)]).toEqual([args, path, true]);
      expect(revealsIn(outputs, [secret])).toEqual([]);
    }
  });

  test('Net-SNMP slots preserve mixed quote delimiters and following options', () => {
    const privacy = 'example-H5q6j8m';
    const source = `trapsess -tag '-Aexample-label' -v 3 -A "${K1} ${K2}" "-X${privacy}" -l authPriv 192.0.2.1`;
    const outputs = coreOutputs('cumulus-linux', source);
    expect(outputs.S).toBe(`trapsess -tag '-Aexample-label' -v 3 -A "****" "-X****" -l authPriv 192.0.2.1`);
    expect(revealsIn(outputs, [K1, K2, privacy])).toEqual([]);
    // Quoting the flag itself sends it to the getopt pass as -n with an attached context name.
    expectHiddenEverywhere('cumulus-linux', `trapsess "-name" -A${K1} 192.0.2.1`, [K1]);
  });

  test('Net-SNMP slots preserve defaults whose comments have a name word', () => {
    for (const source of [
      'com2sec sample 192.0.2.0/24 public # name',
      'trap2sink 192.0.2.1 public # name',
      'trapsess -v 2c -cpublic 192.0.2.1 # name',
    ]) {
      const outputs = coreOutputs('cumulus-linux', source);
      for (const path of ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'] as const) expect([source, path, outputs[path].includes('public')]).toEqual([source, path, true]);
    }
    expect(coreOutputs('cumulus-linux', 'com2sec sample 192.0.2.0/24 public # name').S).toBe('com2sec sample 192.0.2.0/24 public # ****');
  });

  test('Net-SNMP slots read repeated attached defaults with linear work', () => {
    const counts = [64, 256, 1024].map((n) => {
      const source = `trapsess -v 2c ${'-cpublic '.repeat(n)}192.0.2.1`;
      const { work, result } = countBuiltinWork(() => secretSpans(source));
      expect(result).toEqual([]);
      return work;
    });
    const [small, medium, large] = counts;
    expect(small).toBeGreaterThan(0);
    expect(medium).toBeLessThanOrEqual(4.5 * (small ?? 0));
    expect(large).toBeLessThanOrEqual(4.5 * (medium ?? 0));
  });

  test('the -C privacy spellings are algorithms and other words are not', () => {
    for (const word of ['aes-256-c', 'aes-192-c', 'aes256c', 'aes192c']) expect([word, isAlgorithm(word)]).toEqual([word, true]);
    for (const word of ['desc', 'aesc', 'shac', 'md5c', 'description']) expect([word, isAlgorithm(word)]).toEqual([word, false]);
  });

  test('a -C spelling before a word that starts a value of its own is the key, as before', () => {
    const text = `snmp-server user u g v3 auth sha ${K2} priv aes256c password ${K1}`;
    expectHiddenEverywhere('cisco-ios', text, [K1, K2]);
    const outputs = coreOutputs('cisco-ios', text);
    for (const path of ['W', 'S', 'L', 'Z0', 'Z1'] as const) expect([path, outputs[path].includes(' aes256c ')]).toEqual([path, false]);
    // and Net-SNMP's `defPassphrase` is a keyword only where it starts its line: after a value it is read as before
    const after = coreOutputs('cisco-ios', `enable secret ${K2} defPassphrase ${K1}`);
    for (const path of ['W', 'S', 'L', 'Z0'] as const) expect([path, after[path].includes('defPassphrase')]).toEqual([path, false]);
  });

  test('a default community in a Net-SNMP line is shown on every path, a look-alike is not', () => {
    const shownPaths: readonly CorePath[] = ['T', 'W', 'S', 'L', 'M', 'N', 'Z0', 'Z1'];
    for (const text of ['rocommunity public 192.0.2.0/24', 'com2sec local default public', 'trapsess -v 2c -c public 192.0.2.2']) {
      const outputs = coreOutputs('cumulus-linux', text);
      for (const path of shownPaths) expect([text, path, outputs[path].includes('public')]).toEqual([text, path, true]);
    }
    const lookAlike = coreOutputs('cumulus-linux', 'rocommunity public1 192.0.2.0/24');
    for (const path of ['W', 'L', 'M', 'N', 'Z0'] as const) expect([path, lookAlike[path].includes('public1')]).toEqual([path, false]);
    expect(revealsIn(coreOutputs('cumulus-linux', 'com2sec local default public1'), ['public1'])).toEqual([]);
  });
});

describe('commented credential settings', () => {
  test('reads the named Net-SNMP slots after a single leading hash', () => {
    for (const [line, shown, placeholder, replacedComment] of [
      [`#rocommunity ${K1}`, '#rocommunity ****', '#rocommunity sfcommunity-1', '#sftext-1'],
      [`\t# rocommunity ${K1} 192.0.2.0/24`, '\t# rocommunity **** 192.0.2.0/24', '\t# rocommunity sfcommunity-1 192.0.2.0/24', '\t# sftext-1'],
      [`# com2sec local default ${K1}`, '# com2sec local default ****', '# com2sec local default sfcommunity-1', '# sftext-1'],
      [`# trap2sink udp:192.0.2.1:162 ${K1} 162`, '# trap2sink udp:192.0.2.1:162 **** 162', '# trap2sink udp:192.0.2.1:162 sfcommunity-1 162', '# sftext-1'],
      [`# trapsess -v 3 -u u1 -A${K1} 192.0.2.1`, '# trapsess -v 3 -u u1 -A**** 192.0.2.1', '# trapsess -v 3 -u u1 -Asfsecret-1 192.0.2.1', '# sftext-1'],
      [`#defAuthPassphrase ${K1}`, '#defAuthPassphrase ****', '#defAuthPassphrase sfsecret-1', '#sftext-1'],
      [`# createUser u1 SHA ${K1} AES ${K2}`, '# createUser u1 SHA **** AES ****', '# createUser u1 SHA sfsecret-1 AES sfsecret-2', '# sftext-1'],
    ] as const) {
      const outputs = coreOutputs('cumulus-linux', line);
      for (const path of ['W', 'S', 'L'] as const) expect([line, path, outputs[path]]).toEqual([line, path, shown]);
      expect(secretValueOffset(line)).toBe(line.indexOf(K1));
      expect(secretSpans(line).map(({ start, end }) => [start, line.slice(start, end)])).toEqual(
        line.includes(K2) ? [[line.indexOf(K1), K1], [line.indexOf(K2), K2]] : [[line.indexOf(K1), K1]]
      );
      expect(outputs.Z1).toBe(placeholder);
      expect(outputs.Z0).toBe(replacedComment);
      expect(revealsIn(outputs, [K1, K2])).toEqual([]);
    }
  });

  test('keeps a quoted hash in its passphrase and keeps later comment text separate', () => {
    const key = `${K1} #${K2}`;
    const line = `# trapsess -v 3 -A "${key}" 192.0.2.1 # explanatory note`;
    const outputs = coreOutputs('cumulus-linux', line);
    expect(secretSpans(line).map(({ start, end }) => [start, line.slice(start, end)])).toEqual([[line.indexOf(K1), key]]);
    expect(revealsIn(outputs, [K1, K2])).toEqual([]);
    expect(outputs.S).toBe('# trapsess -v 3 -A "****" 192.0.2.1 # explanatory note');
    expect(outputs.Z1).toBe('# trapsess -v 3 -A "sfsecret-1" 192.0.2.1 # explanatory note');
  });

  test('continues an escaped credential across a space before a hash', () => {
    const key = `${K1}\\ #${K2}`;
    const line = `# trapsess -v 3 -A${key} -l authPriv 192.0.2.1 # annotation`;
    const outputs = coreOutputs('cumulus-linux', line);
    expect(secretSpans(line).map(({ start, end }) => [start, line.slice(start, end)])).toEqual([[line.indexOf(K1), key]]);
    expect(outputs.S).toBe('# trapsess -v 3 -A**** -l authPriv 192.0.2.1 # annotation');
    expect(outputs.Z1).toBe('# trapsess -v 3 -Asfsecret-1 -l authPriv 192.0.2.1 # annotation');
    expect(revealsIn(outputs, [K1, K2])).toEqual([]);
  });

  test('keeps the new hash reader anchored to a credential directive', () => {
    const vendorId = 'cumulus-linux';
    for (const line of [
      `##rocommunity ${K1}`,
      `# review rocommunity ${K1}`,
      `# "rocommunity" ${K1}`,
      `#rocommunity-note ${K1}`,
      `!rocommunity ${K1}`,
      `/* rocommunity ${K1} */`,
    ]) {
      expect(secretSpans(line)).toEqual([]);
      expect(coreOutputs(vendorId, line).W).toBe(line);
      expect(sanitizeConfig(line, { vendorId, keepText: true }).text).toBe(line);
    }
    const line = '# rocommunity public 192.0.2.0/24 # note name';
    const outputs = coreOutputs(vendorId, line);
    for (const path of ['W', 'S', 'L', 'Z1'] as const) expect([path, outputs[path]]).toEqual([path, line]);
  });

  test('preserves Junos block boundaries and the SR OS hash leader', () => {
    const line = `/* ike-key ${K1} */ authentication-key ${K2};`;
    const junos = coreOutputs('juniper-junos', line);
    expect(junos.S).toBe('/* ike-key **** */ authentication-key ****;');
    expect(junos.Z0).toBe('/* sftext-1 */ authentication-key sfsecret-1;');
    expect(junos.Z1).toBe('/* ike-key sfsecret-1 */ authentication-key sfsecret-2;');
    expect(revealsIn(junos, [K1, K2])).toEqual([]);
    expect(secretSpans(line).map(({ start, end }) => [start, line.slice(start, end)])).toEqual([[line.indexOf(K1), K1], [line.indexOf(K2), K2]]);

    const sros = coreOutputs('nokia-sros', `# ike-key ${K1}`);
    expect(sros.W).toBe('# ike-key ****');
    expect(sros.Z0).toBe('# sftext-1');
    expect(sros.Z1).toBe('# ike-key sfsecret-1');
    expect(revealsIn(sros, [K1])).toEqual([]);
  });

  test('preserves Junos community syntax, header and suppression comments', () => {
    for (const [line, exact, shared] of [
      [`# community-name "${K1}";`, '# community-name "****";', '# community-name "sfcommunity-1";'],
      [`/*community-name "${K1}"; */`, '/*community-name "****"; */', '/*community-name "sfcommunity-1"; */'],
    ] as const) {
      const outputs = coreOutputs('juniper-junos', line);
      for (const path of ['W', 'S', 'L'] as const) expect([path, outputs[path]]).toEqual([path, exact]);
      expect(secretSpans(line).map(({ start, end }) => [start, line.slice(start, end)])).toEqual([[line.indexOf(K1), K1]]);
      expect(outputs.Z1).toBe(shared);
    }
    const kept = '## SECRET-DATA\n# sentriflow-disable-next-line JUN-SEC-001 -- scheduled maintenance';
    const vendorId = 'juniper-junos';
    expect(sanitizeConfig(kept, { vendorId, keepText: true }).text).toBe(kept);
    expect(kept.split('\n').flatMap((line) => secretSpans(line))).toEqual([]);
  });
});

describe('ike-key and community-name after a Junos annotation', () => {
  test('the value is masked on every path', () => {
    for (const note of ['inactive:', 'replace:', 'protect:']) {
      expectHiddenEverywhere('juniper-junos', `security {\n    ike {\n        ${note} ike-key ${K2} {\n            pre-shared-key ascii-text ${K1};\n        }\n    }\n}`, [K1, K2]);
      expectHiddenEverywhere('juniper-junos', `snmp {\n    v3 {\n        snmp-community idx1 {\n            ${note} community-name "${K1}";\n        }\n    }\n}`, [K1]);
    }
  });
});

const PATHS: readonly CorePath[] = ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'];

/** The words these readings add: algorithms, keywords, community words, the hints, and the IPsec and annotation words. */
const ADDED: readonly string[] = [
  'AES-256-C',
  'aes-192-c',
  'AES256C',
  'aes192c',
  'defAuthPassphrase',
  'defPrivPassphrase',
  'defPassphrase',
  'rocommunity',
  'rwcommunity',
  'rocommunity6',
  'rwcommunity6',
  'trapcommunity',
  'trapsess',
  'com2sec',
  'com2sec6',
  'aes-cbc',
  'esp',
  'spi',
  'ipsec',
  'null',
  'inactive:',
  'replace:',
  'protect:',
];

describe('the words these readings add, used as the value itself', () => {
  test('each is masked in a plain, an SNMPv3 and a new position', () => {
    // a layout with the word as its value, and the text that holds the word where the value shows
    const positions: ReadonlyArray<readonly [string, string, (w: string) => string, (w: string) => string]> = [
      ['enable', 'cisco-ios', (w) => `enable secret ${w}`, (w) => `secret ${w}`],
      ['username', 'cisco-ios', (w) => `username admin secret ${w} privilege 15`, (w) => `secret ${w} `],
      ['v3 auth', 'cisco-ios', (w) => `snmp-server user u g v3 auth sha ${w} priv aes 128 ${K2}`, (w) => ` ${w} priv`],
      ['v3 priv', 'cisco-ios', (w) => `snmp-server user u g v3 auth sha ${K1} priv aes 128 ${w}`, (w) => `128 ${w}`],
      ['nxos v3 priv', 'cisco-nxos', (w) => `snmp-server user u1 network-admin auth md5 ${K1} priv ${w}`, (w) => `priv ${w}`],
      ['nxos priv localizedkey', 'cisco-nxos', (w) => `snmp-server user u1 network-admin auth md5 ${K2} priv ${w} localizedkey`, (w) => `priv ${w} `],
      ['exos privacy volatile', 'extreme-exos', (w) => `configure snmpv3 add user u1 authentication md5 ${K2} privacy ${w} volatile`, (w) => `privacy ${w} `],
      ['community', 'cisco-ios', (w) => `snmp-server community ${w} RO`, (w) => ` ${w} RO`],
      ['ipsec', 'cisco-ios', (w) => `interface Gi1\n ipv6 ospf authentication ipsec spi 500 sha1 ${w}`, (w) => `sha1 ${w}`],
      ['esp', 'cisco-ios', (w) => `interface Gi1\n ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128 ${w} sha1 ${K1}`, (w) => `128 ${w} `],
      ['createUser', 'cumulus-linux', (w) => `createUser u1 SHA ${w} AES-256-C ${K1}`, (w) => `SHA ${w} `],
      ['createUser privacy', 'cumulus-linux', (w) => `createUser u1 SHA ${K2} AES-256-C ${w}`, (w) => `-C ${w}`],
      ['rocommunity', 'cumulus-linux', (w) => `rocommunity ${w} 192.0.2.0/24`, (w) => `y ${w} `],
      ['com2sec', 'cumulus-linux', (w) => `com2sec local default ${w}`, (w) => `default ${w}`],
      ['defPassphrase', 'cumulus-linux', (w) => `defPassphrase ${w}`, (w) => `e ${w}`],
      ['trapsess -A', 'cumulus-linux', (w) => `trapsess -v 3 -u u1 -a SHA -A ${w} -x AES -X ${K2} 192.0.2.1`, (w) => `-A ${w} `],
      ['trapsess -c', 'cumulus-linux', (w) => `trapsess -v 2c -c ${w} 192.0.2.2`, (w) => `-c ${w} `],
      ['ike-key', 'juniper-junos', (w) => `security {\n    ike {\n        inactive: ike-key ${w} {\n            pre-shared-key ascii-text ${K1};\n        }\n    }\n}`, (w) => `ike-key ${w} `],
    ];
    // a cipher key that starts a value of its own (`esp aes-cbc 128 AES-256-C sha1 <v>`) is read as 0.19.1 reads it
    const ownValue = new Set(['AES-256-C', 'aes-192-c', 'AES256C', 'aes192c', 'aes-cbc', 'defAuthPassphrase', 'defPrivPassphrase', 'defPassphrase']);
    const shown: string[] = [];
    for (const word of ADDED) {
      for (const [name, vendor, layout, pair] of positions) {
        if (name === 'esp' && ownValue.has(word)) continue;
        const outputs = coreOutputs(vendor, layout(word));
        for (const path of PATHS) if (outputs[path].includes(pair(word))) shown.push(`${name} ${word} ${path}`);
        expect([name, word, revealsIn(outputs, [K1, K2])]).toEqual([name, word, []]);
      }
    }
    expect(shown).toEqual([]);
  });
});

/** The listed keywords, as `keywords.ts` writes them. */
const listedKeywords = (): string[] => {
  const source = readFileSync(join(import.meta.dir, '..', 'src', 'engine', 'secrets', 'keywords.ts'), 'utf8');
  const at = source.indexOf('const KEYWORDS');
  return [...source.slice(at, source.indexOf(']);', at)).matchAll(/^\s+'([^']+)',/gm)].map((m) => m[1] ?? '');
};

const NOT_T_O_N: readonly CorePath[] = ['W', 'S', 'L', 'M', 'Z0', 'Z1'];

/**
 * Where each new reading stands, at the start of its line and after a word on it, and the paths on which
 * 0.19.1 shows a key after a word there that starts no value of its own (a number, a storage word, an
 * algorithm, an added word): recorded at 0.19.1, the same for each such word.
 */
const READINGS: ReadonlyArray<readonly [string, string, (words: string) => string, readonly CorePath[]]> = [
  ['ipsec', 'cisco-ios', (w) => `interface Gi1\n ipv6 ospf authentication ipsec spi 500 sha1 ${w}`, PATHS],
  ['ipsec area', 'cisco-ios', (w) => `ipv6 router ospf 1\n area 0 authentication ipsec spi 504 sha1 ${w}`, PATHS],
  ['esp aes-cbc', 'cisco-ios', (w) => `interface Gi1\n ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128 ${w}`, PATHS],
  ['esp 3des', 'cisco-ios', (w) => `interface Gi1\n ospfv3 encryption ipsec spi 508 esp 3des ${w}`, PATHS],
  ['esp null', 'cisco-ios', (w) => `interface Gi1\n ospfv3 encryption ipsec spi 507 esp null ${w}`, PATHS],
  ['nxos ipsec', 'cisco-nxos', (w) => `interface Ethernet1/1\n  ospfv3 authentication ipsec spi 509 sha1 ${w}`, PATHS],
  ['createUser AES-256-C', 'cumulus-linux', (w) => `createUser u1 SHA example-auth-key AES-256-C ${w}`, NOT_T_O_N],
  ['createUser AES192C', 'cumulus-linux', (w) => `createUser -e 0x8000 u1 SHA-256 example-auth-key AES192C ${w}`, NOT_T_O_N],
  ['voss aes256c', 'cisco-ios', (w) => `snmp-server user u1 sha example-auth-key aes256c ${w}`, NOT_T_O_N],
  ['priv aes256c, the key', 'cisco-ios', (w) => `snmp-server user u g v3 auth sha example-auth-key priv aes256c ${w}`, NOT_T_O_N],
  ['nxos priv AES-256-C, the key', 'cisco-nxos', (w) => `snmp-server user u1 network-admin auth md5 example-auth-key priv AES-256-C ${w}`, NOT_T_O_N],
  ['auth aes256c', 'cisco-ios', (w) => `snmp-server user u g v3 auth aes256c ${w}`, PATHS],
  ['authentication aes-256-c', 'extreme-exos', (w) => `configure snmpv3 add user u1 authentication aes-256-c ${w}`, PATHS],
  ['trapsess -A', 'cumulus-linux', (w) => `trapsess -v 3 -u u1 -a SHA -A ${w}`, PATHS],
  ['trapsess -X', 'cumulus-linux', (w) => `trapsess -v 3 -u u1 -x AES -X ${w}`, PATHS],
  ['trapsess -c', 'cumulus-linux', (w) => `trapsess -v 2c -c ${w}`, PATHS],
  ['defPassphrase', 'cumulus-linux', (w) => `defPassphrase ${w}`, PATHS],
  ['defauthpassphrase mid', 'cisco-ios', (w) => `set defauthpassphrase ${w}`, PATHS],
  ['rocommunity', 'cumulus-linux', (w) => `rocommunity ${w}`, PATHS],
  ['rwcommunity6', 'cumulus-linux', (w) => `rwcommunity6 ${w}`, PATHS],
  ['trapcommunity', 'cumulus-linux', (w) => `trapcommunity ${w}`, PATHS],
  ['rocommunity mid', 'cumulus-linux', (w) => `snmp rocommunity ${w}`, PATHS],
  ['com2sec', 'cumulus-linux', (w) => `com2sec local default ${w}`, PATHS],
  ['com2sec -Cn', 'cumulus-linux', (w) => `com2sec -Cn ctx1 ${w}`, PATHS],
  ['inactive ike-key', 'juniper-junos', (w) => `security {\n    ike {\n        inactive: ike-key ${w};\n    }\n}`, ['T', 'W', 'S', 'O', 'L', 'Z0', 'Z1']],
  ['replace community-name', 'juniper-junos', (w) => `snmp {\n    v3 {\n        snmp-community idx1 {\n            replace: community-name ${w};\n        }\n    }\n}`, PATHS],
  ['protect community-name', 'juniper-junos', (w) => `snmp {\n    v3 {\n        snmp-community idx1 {\n            protect: community-name ${w};\n        }\n    }\n}`, PATHS],
  ['ike-key', 'juniper-junos', (w) => `security {\n    ike {\n        ike-key ${w};\n    }\n}`, PATHS],
  ['community-name', 'juniper-junos', (w) => `snmp {\n    v3 {\n        snmp-community idx1 {\n            community-name ${w};\n        }\n    }\n}`, PATHS],
  ['inactive rocommunity', 'juniper-junos', (w) => `snmp {\n    v3 {\n        snmp-community idx1 {\n            inactive: rocommunity ${w};\n        }\n    }\n}`, PATHS],
];

describe('a keyword written after the words these readings know', () => {
  test('keeps its value masked wherever 0.19.1 masks it', () => {
    // a word that starts a value of its own: the key after it is masked on every path
    const keywords = [...listedKeywords(), 'key', 'snmp-community', 'auth md5', 'auth sha', 'priv des', 'authentication md5'];
    // and a word spelled like a keyword, read before as that keyword with the key as its value
    const spelled = ['authentication-key', 'pre-shared-key', 'tacacs-secret', 'example-my-secret', 'my-password', 'Auth-Key', 'x-secret', 'SECRET-KEY'];
    // what the finder passes over before a keyword's value: storage words, numbers, a marker, a level, an algorithm and a size
    const between = ['', '7', '0', '3', 'cipher', 'plain', 'encrypted', 'ascii-text', 'hex', 'clear', 'level 1', 'md5', 'sha1', 'aes 128', '128', 'key'];
    const starters = [...keywords.flatMap((k) => (k === 'snmp-community' ? [''] : ['', '7', 'hex']).map((b) => `${k} ${b}`.trim())), ...spelled.flatMap((k) => between.map((b) => `${k} ${b}`.trim()))];
    expect(starters.length).toBeGreaterThan(200);
    const others = ['community', '7', '0', '128', 'cipher', 'plain', 'hex', 'clear', 'level 1', 'md5', 'sha1', 'aes 128', ...ADDED, '-A', '-X', '-c'];
    const found: string[] = [];
    for (const [name, vendor, layout, atRel] of READINGS) {
      for (const word of starters) for (const shown of revealsIn(coreOutputs(vendor, layout(`${word} ${K1}`)), [K1])) found.push(`${name} | ${word} ${shown}`);
      for (const word of others) {
        for (const shown of revealsIn(coreOutputs(vendor, layout(`${word} ${K1}`)), [K1])) {
          if (!atRel.includes(shown.split(':')[0] as CorePath)) found.push(`${name} | ${word} ${shown}`);
        }
      }
    }
    expect(found).toEqual([]);
  }, 120_000);
});

describe('readings that give way to the earlier one', () => {
  test('a community spelled like a keyword keeps the word after it masked', () => {
    for (const text of [
      `rocommunity authentication-key ${K1}`,
      `rwcommunity6 pre-shared-key ${K1}`,
      `trapcommunity example-my-secret ${K1}`,
      `rocommunity my-password ${K1} 192.0.2.0/24`,
      `rwcommunity Auth-Key ${K1}`,
    ]) {
      expectHiddenEverywhere('cumulus-linux', text, [K1]);
    }
    for (const line of ['protect: community-name authentication-key', 'inactive: community-name tacacs-secret', 'replace: community-name authentication-key', 'inactive: rocommunity pre-shared-key']) {
      expectHiddenEverywhere('juniper-junos', `snmp {\n    v3 {\n        snmp-community idx1 {\n            ${line} ${K1};\n        }\n    }\n}`, [K1]);
    }
  });

  test('an AES-C spelling after priv or privacy is the key', () => {
    expectHiddenEverywhere('cisco-nxos', `snmp-server user u1 network-admin auth md5 ${K2} priv AES-256-C localizedkey`, [K2, 'AES-256-C']);
    expectHiddenEverywhere('cisco-nxos', `snmp-server user u1 network-admin auth md5 ${K2} priv AES-256-C engineID 00:00:00:63:00:01`, [K2, 'AES-256-C']);
    expectHiddenEverywhere('extreme-exos', `configure snmpv3 add user u1 authentication md5 ${K2} privacy AES-256-C volatile`, [K2, 'AES-256-C']);
    expectHiddenEverywhere('extreme-exos', `configure snmpv3 add user u1 authentication md5 ${K2} privacy aes256c volatile`, [K2, 'aes256c']);
    expect(isAlgorithm('aes128c')).toBe(false);
  });

  test('only a trapsess option value is one word', () => {
    expectHiddenEverywhere('cumulus-linux', `trapsess -v 3 -u secret ${K2} Example-Second9 -a SHA 192.0.2.1`, [K2, 'Example-Second9']);
    expectHiddenEverywhere('cumulus-linux', `trapsess -v 3 -u u1 -a SHA -A ${K1} 192.0.2.1 password ${K2} Example-Second9`, [K1, K2, 'Example-Second9']);
    // a passphrase spelled like a keyword: the options after it stay masked on S and in the sanitised text, as at 0.19.1
    for (const word of ['password', 'secret']) {
      const outputs = coreOutputs('cumulus-linux', `trapsess -v 3 -u u1 -a SHA -A ${word} -x AES -X ${K2} 192.0.2.1`);
      for (const path of ['S', 'Z0', 'Z1'] as const) expect([word, path, outputs[path].includes('-X')]).toEqual([word, path, false]);
      expect(revealsIn(outputs, [K2])).toEqual([]);
    }
  });

  test('a number before an AES-C spelling stays a value', () => {
    const outputs = coreOutputs('cumulus-linux', `createUser u1 SHA 500 AES-256-C ${K1}`);
    for (const path of ['S', 'Z0', 'Z1'] as const) expect([path, outputs[path].split(' ').includes('500')]).toEqual([path, false]);
    expect(revealsIn(outputs, [K1])).toEqual([]);
  });
});

describe('earlier readings kept in full', () => {
  test('what a keyword-spelled value took before stays masked, past storage words, numbers and markers', () => {
    for (const middle of ['7', '0', 'cipher', 'hex', 'level 1', 'md5', 'aes 128', 'ascii-text']) {
      expectHiddenEverywhere('cumulus-linux', `rocommunity authentication-key ${middle} ${K1}`, [K1]);
      expectHiddenEverywhere('cumulus-linux', `trapcommunity example-my-secret ${middle} ${K1}`, [K1]);
    }
    expectHiddenEverywhere('cumulus-linux', `defPassphrase authentication-key hex ${K1}`, [K1]);
    expectHiddenEverywhere('cisco-ios', `interface Gi1\n ipv6 ospf authentication ipsec spi 500 sha1 authentication-key hex ${K1}`, [K1]);
    expectHiddenEverywhere('cumulus-linux', `createUser u1 SHA ${K2} AES-256-C authentication-key hex ${K1}`, [K1, K2]);
    expectHiddenEverywhere('juniper-junos', `security {\n    ike {\n        ike-key authentication-key hex ${K1};\n    }\n}`, [K1]);
    expectHiddenEverywhere('juniper-junos', `security {\n    ike {\n        inactive: ike-key authentication-key hex ${K1};\n    }\n}`, [K1]);
    expectHiddenEverywhere('juniper-junos', `snmp {\n    v3 {\n        snmp-community idx1 {\n            community-name tacacs-secret hex ${K1};\n        }\n    }\n}`, [K1]);
    // a word the keyword took before stays a value, not a community the sanitiser keeps (`community`)
    const kept = coreOutputs('cumulus-linux', `rocommunity authentication-key community ${K1}`);
    for (const path of ['S', 'Z0', 'Z1'] as const) expect([path, kept[path].includes(' community ')]).toEqual([path, false]);
  });

  test('a trapsess option value never ends the later words of a value before it', () => {
    for (const text of [
      `trapsess -v 3 -u secret -A ${K2} Example-Tail9 192.0.2.1`,
      `trapsess -v 3 -u password -X ${K2} Example-Tail9 192.0.2.1`,
      `trapsess -v 3 -u u1 -A secret -X ${K2} Example-Tail9 192.0.2.1`,
      `trapsess -v 3 -u secret ${K1} -A ${K2} Example-Tail9 192.0.2.1`,
    ]) {
      expectHiddenEverywhere('cumulus-linux', text, [K1, K2, 'Example-Tail9']);
    }
    // a number on a Net-SNMP line is a value, never a key number the sanitiser keeps
    const outputs = coreOutputs('cumulus-linux', `trapsess -v 2c -c snmp-community 7 ${K1}`);
    for (const path of ['Z0', 'Z1'] as const) expect([path, outputs[path].split(' ').includes('7')]).toEqual([path, false]);
  });

  test('an AES-C spelling names the createUser algorithm only in its slot', () => {
    for (const [vendor, text] of [
      ['cumulus-linux', `createUser u1 SHA example-auth-key AES-256-C AES-256-C ${K1}`],
      ['cumulus-linux', `createUser u1 SHA example-auth-key AES-256-C -l AES-256-C ${K1}`],
      ['extreme-voss', `snmp-server user u1 sha example-auth-key aes256c aes256c ${K1}`],
    ] as const) {
      const outputs = coreOutputs(vendor, text);
      // the word in the privacy key's slot is replaced, as before (the sanitiser replaces the same text in the slot before it too)
      for (const path of ['Z0', 'Z1'] as const) expect([text, path, /aes-?256-?c/i.test(outputs[path])]).toEqual([text, path, false]);
      expect(revealsIn(outputs, [K1])).toEqual([]);
    }
    // a passphrase spelled like the algorithm, and the algorithm after it
    expectHiddenEverywhere('cumulus-linux', `createUser u1 SHA AES-256-C AES-256-C ${K1}`, [K1]);
  });
});
