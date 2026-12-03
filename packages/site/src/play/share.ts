/**
 * The "Sanitise to share" panel (gecko#60 Task 8), bundled by scripts/build-playground.ts
 * into public/play/share.<hash8>.js. The page script (src/play/ui.ts) imports it on the
 * first click of "Sanitise to share" and calls `openShare` on every click.
 *
 * It asks the engine worker to sanitise the editor's text (through `run`), shows what
 * was replaced, and copies the sanitised text to the clipboard. Nothing is sent and
 * nothing is stored: no network or storage API, and the contribute link is a fixed
 * address that the person follows and pastes into themselves. All HTML comes from
 * share-logic.ts, where config text is escaped; no element is made from it.
 */
import type { SanitizeOutcome } from '../lib/types';
import type { SanitizeCheck } from './runner';
import { busyHtml, failedHtml, panelHtml, type ShareLinks } from './share-logic';

/** Bumped by every run, so a reply that arrives after a newer run is dropped. */
let gen = 0;
/** The outcome the panel shows; undefined while a run is pending or after a failure (Copy then does nothing). */
let shown: SanitizeOutcome | undefined;
/** "Keep descriptions and comments", kept for the next click of "Sanitise to share". */
let keep = false;
/** Puts "Copy sanitised config" back 2 s after the latest copy. */
let copiedTimer: ReturnType<typeof setTimeout> | undefined;

function copy(button: HTMLButtonElement, pre: HTMLElement | null, text: string): void {
  // No clipboard, or it refused: select the text for Ctrl+C. Over the preview limit the
  // preview holds only the changed lines, so it first gets the whole text, and the note
  // that says so goes.
  const select = (): void => {
    if (!pre) return;
    if (pre.querySelector('.san-ln')) {
      pre.textContent = text;
      document.getElementById('share-big')?.remove();
    }
    const range = document.createRange();
    range.selectNodeContents(pre);
    const selection = getSelection();
    selection?.removeAllRanges();
    selection?.addRange(range);
    button.textContent = 'Press Ctrl+C to copy';
  };
  if (!navigator.clipboard) return select();
  navigator.clipboard.writeText(text).then(() => {
    button.textContent = 'Copied';
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => (button.textContent = 'Copy sanitised config'), 2000);
  }, select);
}

export default function openShare(host: HTMLElement, run: (keepText: boolean) => Promise<SanitizeCheck>, links: ShareLinks): void {
  /** Runs the sanitiser and paints the result, then focuses `focus` (the heading after a failure). */
  const go = async (keepText: boolean, focus: string): Promise<void> => {
    const mine = ++gen;
    shown = undefined;
    host.setAttribute('aria-busy', 'true');
    let r: SanitizeCheck;
    try {
      r = await run(keepText);
    } catch (e) {
      r = { error: e instanceof Error ? e.message : String(e) };
    }
    // A newer run, or an edit hid the panel: this text no longer matches the editor.
    if (mine !== gen || host.hidden) return;
    host.removeAttribute('aria-busy');
    shown = 'sanitized' in r ? r.sanitized : undefined;
    host.innerHTML = shown ? panelHtml(shown, keepText, links) : failedHtml('error' in r ? r.error : undefined);
    host.querySelector<HTMLElement>(shown ? focus : '#share-h')?.focus();
  };

  host.onchange = (e) => {
    const box = e.target;
    if (!(box instanceof HTMLInputElement) || box.id !== 'share-keep') return;
    keep = box.checked;
    void go(keep, '#share-keep');
  };
  host.onclick = (e) => {
    const button = (e.target as Element).closest<HTMLButtonElement>('#share-copy');
    if (button && shown) copy(button, host.querySelector<HTMLElement>('#share-pre'), shown.text);
  };

  host.innerHTML = busyHtml();
  host.hidden = false;
  void go(keep, '#share-h');
}
