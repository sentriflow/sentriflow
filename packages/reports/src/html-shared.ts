import { createHash } from 'node:crypto';

export const audienceLabels = { internal: 'Internal', executive: 'Executive', anonymised: 'Anonymised' };

const dateFormatter = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short',
});

export function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

function cspHash(source: string): string {
  return "'sha256-" + createHash('sha256').update(source).digest('base64') + "'";
}

export function contentSecurityPolicy(styles: string, script: string): string {
  return `default-src 'none'; base-uri 'none'; form-action 'none'; style-src ${cspHash(styles)}; script-src ${script ? cspHash(script) : "'none'"}`;
}

export function date(value: string): string {
  const instant = new Date(value);
  return Number.isFinite(instant.getTime())
    ? `<time datetime="${instant.toISOString()}">${dateFormatter.format(instant)} UTC</time>`
    : 'Date unavailable';
}

export function quantity(count: number, singular: string, plural = singular + 's'): string {
  return `${count} ${count === 1 ? singular : plural}`;
}
