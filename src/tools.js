'use strict';
// Pro tools for AWS SAM & Serverless Viewer:
//   1. auditServerlessIam: Offline Markdown Lambda runtime, API route, IAM wildcard and secret audit.
//   2. diffServerlessConfig: Compare two template.yaml, serverless.yml or samconfig.toml files in Markdown.
//   3. exportServerlessMatrix: Non-destructive Markdown and CSV Lambda/route/IAM/env matrix export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseServerlessConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildMatrixCsv,
  buildMatrixMarkdown,
} = require('./samview');

const MATCH_RE = /^(template\.ya?ml|sam-template\.ya?ml|serverless\.ya?ml|samconfig\.(toml|ya?ml))$/i;

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select template.yaml, serverless.yml or samconfig.toml file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && MATCH_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: { 'AWS SAM & Serverless': ['yaml', 'yml', 'toml'] },
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listServerlessConfigsInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git' || e.name === '.aws-sam' || e.name === '.serverless') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && MATCH_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditServerlessIam(uri, opts = {}) {
    if (!(await pro.allowed('auditServerlessIam', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listServerlessConfigsInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No template.yaml, serverless.yml or samconfig.toml files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      const label = isDir ? path.relative(targetPath, f) : path.basename(f);
      entries.push({ fileName: label, parsed: parseServerlessConfig(buf, path.basename(f)) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditServerlessIam');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffServerlessConfig(uri, opts = {}) {
    if (!(await pro.allowed('diffServerlessConfig', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline AWS SAM or Serverless file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { 'AWS SAM & Serverless': ['yaml', 'yml', 'toml'] },
        openLabel: 'Select second AWS SAM or Serverless file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildDiffMarkdown(
      leftName,
      parseServerlessConfig(leftBuf, leftName),
      rightName,
      parseServerlessConfig(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffServerlessConfig');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportServerlessMatrix(uri, opts = {}) {
    if (!(await pro.allowed('exportServerlessMatrix', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const baseName = path.basename(targetPath);
    const parsed = parseServerlessConfig(Buffer.from(bytes), baseName);
    const stemRaw = baseName.replace(/[^a-zA-Z0-9._-]+/g, '_') || 'sam-serverless';
    const defaultOut = uniquePath(path.join(path.dirname(targetPath), `${stemRaw}.matrix.csv`));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        filters: { 'CSV Serverless Matrix': ['csv'] },
        saveLabel: 'Save Markdown and CSV serverless matrix',
      });
    if (!saveUri) return undefined;

    const csvPath = uniquePath(saveUri.fsPath);
    const dir = path.dirname(csvPath);
    const stem = path.basename(csvPath, '.csv').replace(/\.matrix$/i, '');
    const mdPath = uniquePath(path.join(dir, `${stem}.matrix.md`));

    fs.writeFileSync(csvPath, buildMatrixCsv(parsed), 'utf8');
    fs.writeFileSync(mdPath, buildMatrixMarkdown(parsed, baseName), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportServerlessMatrix');
    if (reach) reach.refresh();
    return { files: [csvPath, mdPath], items: parsed.rows.length };
  }

  return { auditServerlessIam, diffServerlessConfig, exportServerlessMatrix };
}

module.exports = { createTools, uniquePath, listServerlessConfigsInDir };
