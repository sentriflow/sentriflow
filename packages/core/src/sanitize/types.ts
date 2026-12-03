// Shared types of the config sanitiser (gecko#60). See the sanitiser design D1-D10.

export type SanitizeCategory =
  | 'secret'
  | 'snmp-community'
  | 'account'
  | 'ipv4'
  | 'ipv6'
  | 'mac'
  | 'serial'
  | 'name'
  | 'text'
  | 'token';

export const SANITIZE_CATEGORIES: readonly SanitizeCategory[] = [
  'secret',
  'snmp-community',
  'account',
  'ipv4',
  'ipv6',
  'mac',
  'serial',
  'name',
  'text',
  'token',
];

export type SanitizeNotice = 'vendor-unknown' | 'parse-failed' | 'ipv4-slots-exhausted';

/**
 * Thrown on a misuse of the sanitiser API (an unknown vendor id, an address asked for as a plain
 * placeholder) and on an internal failure of the sanitiser, so the input is never returned as the
 * output on an error (D2.4). Its message never holds input: no value, line or part of the config.
 */
export class SanitizeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SanitizeError';
  }
}
