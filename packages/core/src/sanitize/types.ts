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

/** Raised for a misuse of the sanitiser API. Its message never holds an input value. */
export class SanitizeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SanitizeError';
  }
}
