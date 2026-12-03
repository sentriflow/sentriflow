/**
 * The playground engine: a module Web Worker the page starts after first paint
 * (plan 1b, ruling C1). scripts/build-playground.ts bundles it with the
 * engine's `scanConfig` into public/play/engine.<hash8>.js.
 *
 * Protocol: posts `{ ready: true }` once loaded; for each request
 * `{ id, content, vendorId? }` replies `{ id, outcome }`, or `{ id, error }`
 * when the request is malformed or the scan throws. Nothing leaves the worker
 * but these replies.
 */
import { scanConfig } from '@engine/browser-entry';
import type { WorkerMessage, WorkerRequest } from '../lib/types';

interface WorkerScope {
  postMessage(message: WorkerMessage): void;
  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void;
}

// The site's type-check uses the DOM lib, where `self` is a Window.
const scope = self as unknown as WorkerScope;

function isRequest(data: unknown): data is WorkerRequest {
  if (typeof data !== 'object' || data === null) return false;
  const r = data as Record<string, unknown>;
  return (
    typeof r['id'] === 'number' &&
    typeof r['content'] === 'string' &&
    (r['vendorId'] === undefined || typeof r['vendorId'] === 'string')
  );
}

scope.addEventListener('message', (event) => {
  const data = event.data;
  if (!isRequest(data)) {
    const id = typeof data === 'object' && data !== null ? (data as Record<string, unknown>)['id'] : undefined;
    scope.postMessage({ id: typeof id === 'number' ? id : -1, error: 'Malformed request' });
    return;
  }
  try {
    scope.postMessage({ id: data.id, outcome: scanConfig(data.content, data.vendorId) });
  } catch (e) {
    scope.postMessage({ id: data.id, error: e instanceof Error ? e.message : String(e) });
  }
});

scope.postMessage({ ready: true });
