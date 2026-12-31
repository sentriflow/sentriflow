import { randomBytes } from 'node:crypto';
import { dirname } from 'node:path';
import * as vscode from 'vscode';
import { ConsistencyPolicyError, mapLayoutPath, parseRepositoryLayout, REPOSITORY_LAYOUT_FILE } from '@sentriflow/core';
import { isConfigFile } from '../utils/helpers';
import { isLocalReportFile, ReportWriteError } from '../utils/writeReport';
import { FOLDER_SCAN_EXCLUDE } from '../ui/scanCoverage';
import {
  containingWorkspace, layoutRelative, layoutResolver, localLayoutsAllowed, readLayout, writeLayout,
} from '../services/repositoryLayout';
import type { ConsistencySnapshot } from '../commands/checkConsistency';
import { layoutHtml } from './layoutView';

function describe(error: unknown) {
  return error instanceof ConsistencyPolicyError ? error.message
    : error instanceof ReportWriteError && error.reason === 'exists'
      ? 'Another layout was created. Reopen the editor to review it.'
      : 'Check the folder, layout file and permissions, then reopen the editor.';
}

type EditorHost = {
  current(): ConsistencySnapshot | undefined;
  beforeSave(root: string): Promise<() => void>;
  saved(root: string): Promise<void>;
};

/** The webview can supply a layout, never a path to read or write. Preview uses filenames only. */
export class LayoutEditor {
  private panel?: vscode.WebviewPanel;
  private opening = false;

  constructor(private prefix: string, private host: EditorHost) {}

  dispose() { this.panel?.dispose(); }

  async show(folder?: vscode.Uri, exclude = false) {
    if (this.panel) {
      this.panel.reveal();
      void vscode.window.showInformationMessage('SentriFlow: Save or close the open repository layout before opening another.');
      return;
    }
    if (this.opening) return;
    this.opening = true;
    try {
      if (!localLayoutsAllowed()) throw new ConsistencyPolicyError('Open a trusted local workspace to configure a layout.');
      if (!folder) {
        const selected = await vscode.window.showOpenDialog({
          title:'SentriFlow: Choose the repository root', canSelectFiles:false, canSelectFolders:true, canSelectMany:false,
        });
        folder = selected?.[0];
      }
      if (!folder) return;
      if (!isLocalReportFile(folder) || !((await vscode.workspace.fs.stat(folder)).type & vscode.FileType.Directory)) {
        throw new ConsistencyPolicyError('Choose a local folder.');
      }
      const target = folder.fsPath;
      let root = target;
      let stagedExclude: string | undefined;
      if (exclude) {
        const workspace = containingWorkspace(target);
        if (!workspace || workspace === target) throw new ConsistencyPolicyError('Choose a subfolder inside the repository.');
        const saved = await layoutResolver()(vscode.Uri.file(dirname(target)), true);
        root = saved?.root ?? workspace;
        const relative = layoutRelative(root, target);
        if (!relative || /[?*\\]/.test(relative)) throw new ConsistencyPolicyError('This folder name cannot be used as a literal exclusion.');
        stagedExclude = relative + '/**';
        parseRepositoryLayout({version:1, exclude:[stagedExclude]});
      }
      const original = await readLayout(root);
      const layout = original?.layout ?? parseRepositoryLayout({version:1});
      const samples = (await vscode.workspace.findFiles(
        new vscode.RelativePattern(vscode.Uri.file(root), '**/*'), FOLDER_SCAN_EXCLUDE,
      )).flatMap(uri => {
        const path = layoutRelative(root, uri.fsPath);
        return path && isConfigFile(uri.path) ? [path] : [];
      }).sort();
      const platforms = new Map<string, string>();
      const scan = this.host.current();
      const subfolder = scan?.scope.length === 1 && scan.layoutRoot ? layoutRelative(root, scan.scope[0]!.fsPath) : undefined;
      if (scan?.layoutRoot === root) {
        for (const device of scan.devices ?? []) {
          const uri = scan.sources.get(device.deviceId)?.uri;
          const path = uri && layoutRelative(root, uri.fsPath);
          if (path && device.vendor) platforms.set(path, device.vendor);
        }
      }
      const panel = this.panel = vscode.window.createWebviewPanel(this.prefix + '.repositoryLayout',
        'SentriFlow: Repository Layout', vscode.ViewColumn.Active,
        {enableScripts:true, localResourceRoots:[], retainContextWhenHidden:true});
      const current = () => {
        if (this.panel !== panel || !localLayoutsAllowed()) throw new ConsistencyPolicyError('Reopen in a trusted local workspace.');
      };
      let saving = false;
      const listener = panel.webview.onDidReceiveMessage(async message => {
        if (this.panel !== panel || saving || !message || typeof message !== 'object') return;
        const {type, requestId} = message;
        if (type === 'cancel') return panel.dispose();
        try {
          current();
          if (type === 'ready') {
            void panel.webview.postMessage({type:'init', root, layout, samples, stagedExclude, subfolder});
            return;
          }
          if ((type !== 'save' && type !== 'preview') || !Number.isSafeInteger(requestId)) return;
          const proposed = parseRepositoryLayout(message.layout);
          if (type === 'preview') {
            const rows = samples.map(path => ({...mapLayoutPath(proposed, path), platform:platforms.get(path)}));
            void panel.webview.postMessage({type, requestId, rows});
            return;
          }
          saving = true;
          const validate = await this.host.beforeSave(root);
          await writeLayout(root, original, proposed, () => { current(); validate(); });
        } catch (error) {
          saving = false;
          void panel.webview.postMessage({type:type === 'preview' ? 'preview' : 'error', requestId, error:describe(error), rows:[]});
          return;
        }
        panel.dispose();
        void vscode.window.showInformationMessage(`SentriFlow: Saved ${REPOSITORY_LAYOUT_FILE} in ${root}.`);
        await this.host.saved(root);
      });
      panel.onDidDispose(() => { listener.dispose(); if (this.panel === panel) this.panel = undefined; });
      panel.webview.html = layoutHtml(randomBytes(18).toString('hex'));
    } catch (error) {
      void vscode.window.showErrorMessage(`SentriFlow: ${describe(error)}`);
    } finally { this.opening = false; }
  }
}
