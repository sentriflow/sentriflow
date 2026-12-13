/** The CLI's human output as the HTML of a terminal block (the home page and /ci/ show the same one). */
import type { Level, TranscriptLine } from './demo';
import { findingMessage } from './finding-message';
import { escapeHtml } from './html';

const termClass: Record<Level, string> = { error: 'te', warning: 'tw', info: 'ti' };

/** One `<pre>` body: the lines coloured the way a terminal shows them. Every value is escaped. */
export function transcriptHtml(transcript: readonly TranscriptLine[]): string {
  return transcript
    .map((t) => {
      switch (t.kind) {
        case 'command':
          return `<span class="p"></span>${escapeHtml(t.text)}`;
        case 'note':
          return `<span class="o">${escapeHtml(t.text)}</span>`;
        case 'text':
          return escapeHtml(t.text);
        case 'finding':
          return `  <span class="o">${escapeHtml(t.location)}</span>  <span class="${termClass[t.level]}">${escapeHtml(t.level.padEnd(7))}</span>  ${escapeHtml(t.message)}  <span class="id">${escapeHtml(t.ruleId)}</span>`;
        case 'summary':
          return `<span class="te">${escapeHtml(t.text)}</span>`;
      }
    })
    .join('\n');
}

/** Earlier CLI releases use unqualified wording for the ICMP unreachables finding. */
export function hasLegacyIcmpAdvice(transcript: readonly TranscriptLine[]): boolean {
  return transcript.some((line) => line.kind === 'finding' && findingMessage(line.ruleId, line.message) !== line.message);
}
