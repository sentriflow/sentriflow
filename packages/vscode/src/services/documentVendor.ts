import * as vscode from 'vscode';
import { getState } from '../state/context';
import { getVendorUndetectedReason, resolveExplicitVendor } from './vendorDetection';

const KEY = 'defaultVendor';

/** Use the configuration for the file being acted on, even from another editor. */
export function defaultVendorSetting(uri: vscode.Uri): string {
  return vscode.workspace.getConfiguration('sentriflow', uri).get<string>(KEY, 'auto');
}

/** A document's current choice and what removing its file override would use. */
export function documentVendorSelection(document: vscode.TextDocument) {
  const { documentVendorOverrides, incrementalParser } = getState();
  const uri = document.uri.toString();
  const override = documentVendorOverrides.get(uri);
  const setting = defaultVendorSetting(document.uri);
  const configured = resolveExplicitVendor(undefined, setting)?.option;
  const explicit = resolveExplicitVendor(override, setting);
  const scopes = configured && vscode.workspace.getConfiguration('sentriflow', document.uri).inspect<string>(KEY);
  const defaultOrigin = scopes?.workspaceFolderValue !== undefined || scopes?.workspaceValue !== undefined
    ? 'workspace default'
    : scopes?.globalValue !== undefined ? 'user default' : 'default setting';
  const reason = explicit ? undefined : getVendorUndetectedReason(uri);
  const vendor = explicit?.option ?? (reason ? undefined : incrementalParser.getCachedVendor(uri));
  const origin = explicit?.source === 'file' ? 'file override' : explicit ? defaultOrigin : 'detected';

  return { override, configured, defaultOrigin, vendor, origin, reason };
}
