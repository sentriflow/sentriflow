// packages/core/src/suppressions/index.ts
//
// Inline and file-based suppressions shared by the CLI and the VS Code
// extension. Pure functions only: callers read files and pass their text.

export * from './types';
export {
  getCommentLeaders,
  parseInlineDirectives,
  INLINE_DIRECTIVE_PREFIX,
} from './inline';
export {
  loadSuppressionFile,
  formatSuppressionFile,
  isUsableReason,
  updateSuppressionFileText,
  SuppressionFileError,
  SUPPRESSION_FILE_NAME,
  SUPPRESSION_FILE_VERSION,
} from './file';
export { applySuppressions } from './apply';
export { escapeSuppressionPath, matchSuppressionGlob, normalizeSuppressionPath } from './glob';
