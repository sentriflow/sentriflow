import * as vscode from 'vscode';
import { explainVendorDetection } from '@sentriflow/core';
import { defaultVendorSetting } from '../services/documentVendor';
import { documentForCommand } from '../services/recentEditor';
import { NO_EDITOR_TEXT } from '../services/scanFeedback';
import { formatVendorDetectionExplanation, resolveExplicitVendor } from '../services/vendorDetection';
import { getState } from '../state/context';
import { SUPPORTED_LANGUAGES } from '../utils/helpers';

/** Read evidence on request without running a scan or changing the parser cache. */
export function cmdExplainVendorDetection(): void {
  const document = documentForCommand();
  if (
    !document || document.isClosed || document.uri.scheme !== 'file' ||
    !SUPPORTED_LANGUAGES.includes(document.languageId)
  ) {
    void vscode.window.showWarningMessage(NO_EDITOR_TEXT);
    return;
  }

  const { outputChannel, documentVendorOverrides, incrementalParser } = getState();
  const uri = document.uri.toString();
  const setting = defaultVendorSetting(document.uri);
  const explicit = resolveExplicitVendor(documentVendorOverrides.get(uri), setting);
  const lines = explicit
    ? [`Selected vendor is ${explicit.option.name}.`, explicit.reason]
    : formatVendorDetectionExplanation(
        explainVendorDetection(document.getText()),
        incrementalParser.getCachedVendor(uri)
      );

  outputChannel.appendLine(['SentriFlow vendor detection', ...lines].join('\n'));
  outputChannel.show(true);
}
