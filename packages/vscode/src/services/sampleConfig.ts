import * as vscode from 'vscode';
import { mkdtemp, rm, rmdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const SAMPLE = [
  '! Synthetic SentriFlow practice file',
  'version 15.2',
  'hostname sample-edge-router',
  '!',
  'line vty 0 4',
  ' transport input telnet ssh',
  '!',
  'end',
  '',
].join('\n');

const sampleFiles = new Map<string, string>();

export function isSampleConfig(uri: string): boolean {
  return sampleFiles.has(uri);
}

export async function closeSampleConfig(
  uri: string,
  vendorOverrides: Map<string, string>,
  log: (message: string) => void
): Promise<void> {
  const file = sampleFiles.get(uri);
  if (!file) return;
  sampleFiles.delete(uri);
  vendorOverrides.delete(uri);
  try {
    await rm(file, { force: true });
    await rmdir(dirname(file));
  } catch (error) {
    log(`Could not remove the temporary sample configuration: ${String(error)}`);
  }
}

export async function closeSampleConfigs(
  vendorOverrides: Map<string, string>,
  log: (message: string) => void
): Promise<void> {
  await Promise.all([...sampleFiles.keys()].map((uri) => closeSampleConfig(uri, vendorOverrides, log)));
}

export async function openSampleConfig(
  vendorOverrides: Map<string, string>,
  log: (message: string) => void
): Promise<void> {
  let sampleUri: string | undefined;
  try {
    // The live scanner and hover provider use file documents. A temporary file
    // makes the exercise editable without adding anything to the workspace.
    const directory = await mkdtemp(join(tmpdir(), 'sentriflow-sample-'));
    const file = join(directory, 'sample-edge-router.cfg');
    const uri = vscode.Uri.file(file);
    sampleUri = uri.toString();
    sampleFiles.set(sampleUri, file);
    await writeFile(file, SAMPLE, { encoding: 'utf8', flag: 'wx' });
    vendorOverrides.set(sampleUri, 'cisco-ios');
    const document = await vscode.workspace.openTextDocument(uri);
    await vscode.window.showTextDocument(document, { preview: false });
  } catch (error) {
    if (sampleUri !== undefined) await closeSampleConfig(sampleUri, vendorOverrides, log);
    log(`Could not open the sample configuration: ${String(error)}`);
    void vscode.window.showErrorMessage('SentriFlow: Could not open the sample configuration. See the SentriFlow output for details.');
  }
}
