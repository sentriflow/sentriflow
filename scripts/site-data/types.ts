// Site data record types. The record types are declared once, in
// the site (packages/site/src/lib/types.ts, no engine imports) and re-exported
// here, so the script and the pages share one definition. Engine types stay here.

import type { IRule, JsonRuleFile } from '@sentriflow/core';
import type * as Core from '../../packages/core/src/index';
import type { RuleExample, runExample } from '../../packages/rules-default/examples/index';

export type { DemoFinding, ExampleFinding, FrameworkRef, HomeDemo, Level, PlaygroundSample, PrereleaseRule, RemovedRule, SiteData, SiteFramework, SiteRule, SiteVendor, Source } from '../../packages/site/src/lib/types';

export interface Engine {
    root: string;
    version: string;
    rules: IRule[];
    core: typeof Core;
    examples: Readonly<Record<string, RuleExample>>;
    runExample: typeof runExample;
    jsonRuleFiles: JsonRuleFile[];
}
