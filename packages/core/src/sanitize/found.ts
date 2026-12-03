// Values found in a config line by the sanitiser (gecko#60, design D8): offsets, category and kind.

import type { SanitizeCategory } from './types';

export type FoundKind = 'host' | 'domain' | 'user' | 'serial' | 'mac' | 'name' | 'text' | 'key';

/** One identity or free-text value of a line, by offsets into the line. */
export interface FoundValue {
  start: number;
  end: number;
  category: SanitizeCategory;
  kind: FoundKind;
}

export const CATEGORY: Readonly<Record<FoundKind, SanitizeCategory>> = {
  host: 'name',
  domain: 'name',
  name: 'name',
  user: 'account',
  serial: 'serial',
  mac: 'mac',
  text: 'text',
  key: 'token',
};

/** A range of a line. */
export interface Span {
  start: number;
  end: number;
}

/** Trims spaces and tabs from both ends of a span. */
export const trimSpan = (line: string, s: Span): Span => {
  let { start, end } = s;
  while (start < end && (line[start] === ' ' || line[start] === '\t')) start++;
  while (end > start && (line[end - 1] === ' ' || line[end - 1] === '\t' || line[end - 1] === '\r' || line[end - 1] === '\n')) end--;
  return { start, end };
};

export const value = (span: Span, kind: FoundKind): FoundValue => ({ ...span, category: CATEGORY[kind], kind });
