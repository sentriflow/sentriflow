/**
 * The flag-on build for the accessibility run while dist/ is built with
 * FRAMEWORKS_PUBLISHED off (plan 1C Task 12): builds the site from the
 * flag-on fixture data (test/frameworks-fixture.ts) into a temporary
 * directory, then serves it as serve.ts serves dist/. playwright.config.ts
 * starts it only when dist/ has no /frameworks/.
 */
import { readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { SiteData } from '../../src/lib/types';
import { SITE, buildSite, flagOnData } from '../frameworks-fixture';

// One fixed directory, cleared before each build: Playwright may stop this
// server without a signal it can handle, so at most one copy is left behind.
const dir = join(tmpdir(), 'sentriflow-site-frameworks-e2e');
rmSync(dir, { recursive: true, force: true });
const real = JSON.parse(readFileSync(join(SITE, 'src', 'data', 'site-data.json'), 'utf8')) as SiteData;
process.env['SITE_DIST'] = buildSite(flagOnData(real), true, dir);

await import('./serve');
