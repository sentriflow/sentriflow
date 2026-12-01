// packages/rule-helpers/src/arista/index.ts
// Re-export all Arista EOS helpers

export * from './helpers';

// Also re-export commonly used common helpers for convenience
export {
  hasChildCommand,
  getChildCommand,
  getChildCommands,
  parseIp,
  resolveBgpNeighbors,
  findBgpNeighborCommand,
} from '../common/helpers';
export type { BgpNeighborTable } from '../common/helpers';
