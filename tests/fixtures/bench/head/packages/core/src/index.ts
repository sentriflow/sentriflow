// A stub engine checkout for tests/corpus/bench.test.ts.
import { stubCore } from '../../../../stub-engine';

export const { detectVendorWithConfidence, SchemaAwareParser, RuleEngine } = stubCore('head', { detect: 1, parse: 12, index: 2, rules: 4 });
