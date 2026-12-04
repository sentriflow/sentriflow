// packages/rules-default/src/cisco/index.ts
// Cisco IOS/IOS-XE/NX-OS specific rules

export * from './ios-rules';
export * from './nxos-rules';

// Re-export helpers from @sentriflow/core for backward compatibility
export * from '@sentriflow/core/helpers/cisco';
