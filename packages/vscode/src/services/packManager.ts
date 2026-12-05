/**
 * Pack Manager Service
 *
 * Applies configuration requested by rule packs registered through the
 * extension API (registerRulePack).
 */

import * as vscode from 'vscode';
import type { RulePack } from '@sentriflow/core';
import { getState } from '../state/context';
import { rescanActiveEditor } from './scanner';

// ============================================================================
// Logging Helpers
// ============================================================================

/**
 * Log a debug message to the output channel.
 */
function log(message: string): void {
  const state = getState();
  if (state.debugMode) {
    state.outputChannel.appendLine(`[DEBUG] ${message}`);
  }
}

// ============================================================================
// Pack Registration
// ============================================================================

/** Outcome of `addRegisteredPack`. */
export type AddPackResult =
  | { readonly ok: true; readonly blocked: boolean }
  | { readonly ok: false; readonly error: string };

/**
 * Add a validated pack from another extension (registerRulePack). A pack
 * named in `sentriflow.blockedPacks` is registered too, turned off: it shows
 * as disabled in the Rules view and Show Rule Packs, with Enable available,
 * and neither its rules nor its `disables` requests apply while it is
 * blocked. Its `disables` prompt is shown only for a pack that is on.
 */
export function addRegisteredPack(pack: RulePack, maxExternalRules: number): AddPackResult {
  const state = getState();
  const config = vscode.workspace.getConfiguration('sentriflow');
  const blocked = config.get<string[]>('blockedPacks', []).includes(pack.name);

  if (state.registeredPacks.has(pack.name)) {
    log(`Warning: Replacing existing pack '${pack.name}'`);
  }

  // Total rule count limit (a replaced pack's rules are not counted twice).
  // Blocked packs count too: their rules are held in memory and come into
  // use when the pack is enabled, without registering it again.
  let currentRuleCount = 0;
  for (const [name, registered] of state.registeredPacks) {
    if (name !== pack.name) currentRuleCount += registered.rules.length;
  }
  if (currentRuleCount + pack.rules.length > maxExternalRules) {
    return {
      ok: false,
      error: `Pack '${pack.name}' has too many rules (${pack.rules.length}). Maximum allowed: ${
        maxExternalRules - currentRuleCount
      }`,
    };
  }

  state.registeredPacks.set(pack.name, pack);
  state.rulesTreeProvider.refresh();
  rescanActiveEditor();

  // Handle disables config (async, don't block registration)
  if (pack.disables && !blocked) {
    void handlePackDisables(pack);
  }
  return { ok: true, blocked };
}

// ============================================================================
// Pack Disable Handling
// ============================================================================

/**
 * Handle pack disable configuration prompts.
 * Prompts the user when a pack requests to disable default rules.
 */
export async function handlePackDisables(pack: RulePack): Promise<void> {
  if (!pack.disables) return;

  const state = getState();

  // Check if we've already prompted for this pack
  const promptedKey = `sentriflow.disablesPrompted.${pack.name}`;
  const alreadyPrompted = state.context.workspaceState.get<boolean>(
    promptedKey,
    false
  );

  if (alreadyPrompted) {
    return;
  }

  // Build description of what will be disabled
  const disableActions: string[] = [];
  if (pack.disables.all) {
    disableActions.push('disable ALL default rules');
  }
  if (pack.disables.vendors?.length) {
    disableActions.push(
      `disable default rules for vendors: ${pack.disables.vendors.join(', ')}`
    );
  }
  if (pack.disables.rules?.length) {
    const ruleCount = pack.disables.rules.length;
    disableActions.push(`disable ${ruleCount} specific default rule(s)`);
  }

  if (disableActions.length === 0) {
    return;
  }

  // Show prompt
  const message = `SentriFlow: Pack '${pack.name}' requests to ${disableActions.join(
    ' and '
  )}. Apply these settings?`;

  const result = await vscode.window.showInformationMessage(
    message,
    { modal: false },
    'Yes, Apply',
    'No, Keep Defaults'
  );

  // Mark as prompted regardless of choice
  await state.context.workspaceState.update(promptedKey, true);

  if (result === 'Yes, Apply') {
    const config = vscode.workspace.getConfiguration('sentriflow');

    // Apply disables.all - disable default rules entirely
    if (pack.disables.all) {
      await config.update(
        'enableDefaultRules',
        false,
        vscode.ConfigurationTarget.Workspace
      );
      log(`Pack '${pack.name}': Disabled all default rules per pack request`);
    }

    // Apply disables.vendors - packs with disables.vendors will automatically override
    // those rules since they have higher priority. Just log it.
    if (pack.disables.vendors?.length) {
      log(
        `Pack '${pack.name}': Will override default rules for vendors: ${pack.disables.vendors.join(', ')}`
      );
    }

    // Apply disables.rules - add to legacy disabled rules set
    if (pack.disables.rules?.length) {
      for (const ruleId of pack.disables.rules) {
        state.disabledRuleIds.add(ruleId);
      }
      log(
        `Pack '${pack.name}': Disabled ${pack.disables.rules.length} specific default rules`
      );
    }

    vscode.window.showInformationMessage(
      `SentriFlow: Applied disable settings from '${pack.name}'`
    );
    state.rulesTreeProvider.refresh();
    rescanActiveEditor();
  } else {
    log(`Pack '${pack.name}': User declined disable settings`);
  }
}
