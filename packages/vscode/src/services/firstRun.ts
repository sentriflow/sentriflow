/**
 * First run
 *
 * The Get Started walkthrough (`contributes.walkthroughs`, id
 * `sentriflow.welcome`) opens by itself once, on the extension's first
 * activation; a `globalState` flag records that it has. Afterwards it opens
 * from "SentriFlow: Get Started". No `vscode` import, so tests can load it.
 */

/** The `globalState` key set once the walkthrough has opened by itself. */
export const WALKTHROUGH_SHOWN_KEY = 'sentriflow.walkthroughShown';

/** The walkthrough's id in package.json. */
export const WALKTHROUGH_ID = 'sentriflow.welcome';

/** The id `workbench.action.openWalkthrough` takes: `<extension id>#<walkthrough id>`. */
export function walkthroughRef(extensionId: string): string {
  return `${extensionId}#${WALKTHROUGH_ID}`;
}

/** Whether the walkthrough should open by itself, given the stored flag. */
export function shouldOpenWalkthrough(shown: unknown): boolean {
  return shown !== true;
}
