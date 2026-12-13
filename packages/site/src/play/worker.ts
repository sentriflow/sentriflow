/**
 * The playground engine: a module Web Worker the page starts after first paint
 * (plan 1b, ruling C1). scripts/build-playground.ts bundles it with the
 * engine's `scanConfig` into public/play/engine.<hash8>.js.
 *
 * Protocol: posts `{ ready: true, sanitize }` once loaded; for each request
 * `{ id, content, vendorId?, kind?, keepText? }` replies `{ id, outcome }` to a
 * scan (no kind, or 'scan') and `{ id, sanitized }` to a 'sanitize' request, or
 * `{ id, error }` when the request is malformed or the work throws. Nothing
 * leaves the worker but these replies.
 *
 * The sanitiser is not in this bundle (ruling A14: it would take the worker
 * over its gzip budget). It is its own same-origin module,
 * public/play/sanitize.<hash8>.js, built only when the engine root has one.
 * The page names it in the worker URL's `sanitize` parameter
 * (`engine.<hash8>.js?sanitize=%2Fplay%2Fsanitize.<hash8>.js`), so the worker
 * knows at start whether it can sanitise, and a worker restarted after a time
 * limit gets it again. It is loaded with `import()` on the first sanitise
 * request, under the playground CSP (`script-src 'self'`).
 */
import { isPartialScanWarning } from '../../../core/src/parser/partialScanWarning';
import { scanConfig } from '@engine/browser-entry';
import { getVendor, SchemaAwareParser, type ParsedNode } from '@engine/parser';
import type { SanitizeOutcome, ScanOutcome, WorkerMessage, WorkerRequest } from '../lib/types';

interface WorkerScope {
  location: { href: string };
  postMessage(message: WorkerMessage): void;
  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void;
}

type SanitizeForShare = (content: string, vendorId?: string, keepText?: boolean) => SanitizeOutcome;

// The site's type-check uses the DOM lib, where `self` is a Window.
const scope = self as unknown as WorkerScope;

/** The path build-playground.ts gives the sanitiser module: `sanitize.` and the first 8 lower-case hex digits of its SHA-256. */
const SANITIZER_PATH = /^\/play\/sanitize\.[0-9a-f]{8}\.js$/;

/**
 * The sanitiser module's absolute URL, from the `sanitize` parameter of this worker's URL. Only
 * the module the build made is accepted: this worker's protocol and origin (so no `blob:`), the
 * path /play/sanitize.<hash8>.js once resolved (so no `..` way out of /play/), no query, no fragment.
 */
function sanitizerUrl(): string | undefined {
  try {
    const here = new URL(scope.location.href);
    const param = here.searchParams.get('sanitize');
    if (!param) return undefined;
    const url = new URL(param, here);
    const built =
      url.protocol === here.protocol &&
      url.origin === here.origin &&
      url.search === '' &&
      url.hash === '' &&
      SANITIZER_PATH.test(url.pathname);
    return built ? url.href : undefined;
  } catch {
    return undefined;
  }
}

const SANITIZER = sanitizerUrl();
let sanitizer: Promise<SanitizeForShare> | undefined;

/** Imports the sanitiser once; a failed import is forgotten, so the next request tries again. */
function loadSanitizer(url: string): Promise<SanitizeForShare> {
  if (sanitizer) return sanitizer;
  const loading = (import(url) as Promise<unknown>).then((mod) => {
    const fn = typeof mod === 'object' && mod !== null ? (mod as Record<string, unknown>)['sanitizeForShare'] : undefined;
    if (typeof fn !== 'function') throw new Error('The sanitiser module has no sanitizeForShare');
    return fn as SanitizeForShare;
  });
  loading.catch(() => {
    if (sanitizer === loading) sanitizer = undefined;
  });
  sanitizer = loading;
  return loading;
}

function isRequest(data: unknown): data is WorkerRequest {
  if (typeof data !== 'object' || data === null) return false;
  const r = data as Record<string, unknown>;
  return (
    typeof r['id'] === 'number' &&
    typeof r['content'] === 'string' &&
    (r['vendorId'] === undefined || typeof r['vendorId'] === 'string') &&
    (r['kind'] === undefined || r['kind'] === 'scan' || r['kind'] === 'sanitize') &&
    (r['keepText'] === undefined || typeof r['keepText'] === 'boolean')
  );
}

const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function sanitize(req: WorkerRequest): void {
  if (SANITIZER === undefined) {
    scope.postMessage({ id: req.id, error: 'This engine has no sanitiser' });
    return;
  }
  loadSanitizer(SANITIZER).then(
    (sanitizeForShare) => {
      try {
        scope.postMessage({ id: req.id, sanitized: sanitizeForShare(req.content, req.vendorId, req.keepText) });
      } catch (e) {
        scope.postMessage({ id: req.id, error: errorText(e) });
      }
    },
    (e: unknown) => scope.postMessage({ id: req.id, error: `The sanitiser did not load: ${errorText(e)}` }),
  );
}

function isStatement(node: ParsedNode): boolean {
  if (node.type === 'virtual_root') return node.children.some(isStatement);
  return node.type !== 'comment';
}

function scanWithStatementStatus(content: string, vendorId?: string): ScanOutcome {
  const outcome = scanConfig(content, vendorId);
  if (!outcome.vendor || outcome.hasConfigurationStatements !== undefined || outcome.findings.length > 0 ||
      outcome.parserWarnings?.some(({ code }) => code === 'UNSUPPORTED_FORMAT' || isPartialScanWarning(code))) {
    return outcome;
  }
  // The worker may be built against an older released engine. Only reparse
  // when that engine did not supply statement status and returned no findings.
  const parser = new SchemaAwareParser({ vendor: getVendor(outcome.vendor.id) });
  return { ...outcome, hasConfigurationStatements: parser.parse(content).some(isStatement) };
}

scope.addEventListener('message', (event) => {
  const data = event.data;
  if (!isRequest(data)) {
    const id = typeof data === 'object' && data !== null ? (data as Record<string, unknown>)['id'] : undefined;
    scope.postMessage({ id: typeof id === 'number' ? id : -1, error: 'Malformed request' });
    return;
  }
  if (data.kind === 'sanitize') return sanitize(data);
  try {
    scope.postMessage({ id: data.id, outcome: scanWithStatementStatus(data.content, data.vendorId) });
  } catch (e) {
    scope.postMessage({ id: data.id, error: errorText(e) });
  }
});

scope.postMessage({ ready: true, sanitize: SANITIZER !== undefined });
