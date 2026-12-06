// A stub engine checkout for tests/corpus/bench.test.ts.
import { stubCore } from '../../../../stub-engine';

export const { detectVendorWithConfidence, SchemaAwareParser, RuleEngine } = stubCore('base', { detect: 1, parse: 10, index: 2, rules: 5 });
