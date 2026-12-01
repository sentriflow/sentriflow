// packages/rule-helpers/src/cisco/index.ts
// Re-export all Cisco helpers

export * from './helpers';

// Also re-export commonly used common helpers for convenience
export {
  hasChildCommand,
  getChildCommand,
  getChildCommands,
  findParentSection,
  resolveBgpNeighbors,
  findBgpNeighborCommand,
} from '../common/helpers';
export type { BgpNeighborTable } from '../common/helpers';
