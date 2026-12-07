// The home-page demonstration (site design 4.3): the engine is run on the
// sample config at build time, the same way the CLI does it (core's scan():
// detect the vendor, keep the rules that apply to it, parse, run, apply inline
// suppressions). Nothing is written by
// hand; packages/site/test/site.test.ts compares the built page with the real
// CLI output.

import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { SiteDataError } from './engine';
import type { DemoFinding, Engine, HomeDemo, Level } from './types';

function isLevel(value: string): value is Level {
    return value === 'error' || value === 'warning' || value === 'info';
}

export function buildHome(engine: Engine, samplePath: string): HomeDemo {
    const { RuleSet, scan } = engine.core;
    const content = readFileSync(samplePath, 'utf8');
    const scanned = scan(content, { rules: new RuleSet(engine.rules) });
    const { detection } = scanned;
    const vendor = detection.vendor;
    if (!vendor) throw new SiteDataError(`${samplePath}: vendor not detected (${detection.reason})`);

    const findings: DemoFinding[] = [];
    for (const r of scanned.results) {
        if (r.passed) continue;
        if (!isLevel(r.level)) throw new SiteDataError(`${r.ruleId}: unexpected level ${String(r.level)}`);
        // loc is 0-based; the CLI prints line 0 when a finding has no location.
        findings.push({ ruleId: r.ruleId, level: r.level, line: r.loc ? r.loc.startLine + 1 : 0, message: r.message });
    }
    // Build rule (site design 4.3): the page must never show a demonstration
    // that no longer finds anything worth showing.
    if (!findings.some((f) => f.level === 'error')) {
        throw new SiteDataError(`${samplePath} no longer produces an error finding; update the sample`);
    }

    const lines = content.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
    return { file: basename(samplePath), vendorId: vendor.id, vendorName: vendor.name, lines, findings };
}
