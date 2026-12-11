import { expect, test } from 'bun:test';
import { coreOutputs, expectHiddenEverywhere } from './helpers/every-path';

test.each(['password', 'encrypted', 'ciphertext', 'Secret', 'key', '6', 'ExamplePrivate9'])(
  'positional credentials stay hidden when the value is %s', value => {
    for (const [vendor, prefix, suffix] of [
      ['cisco-ios', 'crypto isakmp key ', ' address 192.0.2.1 255.255.255.255'],
      ['cisco-ios', 'pre-shared-key address 192.0.2.1 key ', ''],
      ['aruba-aoscx', 'user operator group administrators password ciphertext ', ''],
    ] as const) {
      const outputs = coreOutputs(vendor, prefix + value + suffix);
      for (const [path, output] of Object.entries(outputs)) {
        expect(output, vendor + ' ' + path).not.toContain(prefix + value);
        expect(output, vendor + ' ' + path).not.toContain(prefix.trimEnd().replaceAll(' ', '|') + '|' + value);
      }
    }
  },
);

test.each(['', '0 ', '6 '])('IOS masks typed and untyped keys with prefix "%s"', type => {
  for (const peer of ['address 192.0.2.1', 'address 192.0.2.1 255.255.255.255', 'hostname example']) {
    for (const line of [
      'crypto isakmp key ' + type + 'Secret ' + peer,
      'pre-shared-key ' + peer + ' key ' + type + 'Secret',
    ]) {
      expectHiddenEverywhere('cisco-ios', line, ['Secret']);
      if (line.startsWith('pre-shared-key address')) expect(coreOutputs('cisco-ios', line).W).toContain('192.0.2.1');
    }
  }
});

test.each(['6 hostname address', '0 hostname hostname'])('a peer name resembling syntax keeps both readings hidden %s', tail => {
  for (const output of Object.values(coreOutputs('cisco-ios', 'crypto isakmp key ' + tail))) {
    expect(output).not.toContain(tail[0]!);
  }
});
