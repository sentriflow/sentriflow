// The home-page demonstration (site design 4.3): the engine is run on the
// sample config at build time, the same way the CLI does it (detect the
// vendor, keep the rules that apply to it, parse, run). Nothing is written by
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
    const { RuleEngine, SchemaAwareParser, detectVendorWithConfidence, ruleAppliesToVendor } = engine.core;
    const content = readFileSync(samplePath, 'utf8');
    const detection = detectVendorWithConfidence(content);
    const vendor = detection.vendor;
    if (!vendor) throw new SiteDataError(`${samplePath}: vendor not detected (${detection.reason})`);

    const rules = engine.rules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
    const nodes = new SchemaAwareParser({ vendor }).parse(content);
    const findings: DemoFinding[] = [];
    for (const r of new RuleEngine().run(nodes, rules)) {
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
