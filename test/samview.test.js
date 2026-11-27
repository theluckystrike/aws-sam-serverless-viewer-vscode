'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseServerlessConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildMatrixCsv,
  buildMatrixMarkdown,
} = require('../src/samview');
const { SamViewModel } = require('../src/view');
const { editorHtml } = require('../src/html');

const samplesDir = path.join(__dirname, '..', 'samples');

test('detects AWS SAM Template, Serverless Framework and AWS SAM Config formats', () => {
  assert.equal(detectFormat("AWSTemplateFormatVersion: '2010-09-09'\nTransform: AWS::Serverless-2016-10-31\n", 'template.yaml'), 'AWS SAM Template');
  assert.equal(detectFormat('service: demo\nprovider:\n  name: aws\n', 'serverless.yml'), 'Serverless Framework');
  assert.equal(detectFormat('version = 0.1\n[default.deploy.parameters]\n', 'samconfig.toml'), 'AWS SAM Config');
});

test('parses sample template.yaml functions, routes, IAM wildcards, deprecated runtime and hardcoded secret', () => {
  const buf = fs.readFileSync(path.join(samplesDir, 'template.yaml'));
  const parsed = parseServerlessConfig(buf, 'template.yaml');
  assert.equal(parsed.meta.format, 'AWS SAM Template');
  assert.equal(parsed.functions.length, 2);
  assert.equal(parsed.routes.length, 3);
  assert.ok(parsed.iam.length >= 1);
  assert.ok(parsed.envVars.length >= 3);
  assert.ok(parsed.findings.some((f) => f.rule === 'deprecated-lambda-runtime'));
  assert.ok(parsed.findings.some((f) => f.rule === 'iam-wildcard-action'));
  assert.ok(parsed.findings.some((f) => f.rule === 'iam-wildcard-resource'));
  assert.ok(parsed.findings.some((f) => f.rule === 'plaintext-secret-env'));
  assert.ok(parsed.findings.some((f) => f.rule === 'public-api-no-auth'));
  assert.ok(parsed.findings.some((f) => f.rule === 'excessive-timeout'));
  assert.ok(parsed.findings.some((f) => f.rule === 'wildcard-cors'));
});

test('parses sample serverless.yml and flags deprecated runtime, wildcard CORS and hardcoded secret', () => {
  const buf = fs.readFileSync(path.join(samplesDir, 'serverless.yml'));
  const parsed = parseServerlessConfig(buf, 'serverless.yml');
  assert.equal(parsed.meta.format, 'Serverless Framework');
  assert.equal(parsed.meta.service, 'billing-service');
  assert.equal(parsed.functions.length, 2);
  assert.equal(parsed.routes.length, 3);
  assert.ok(parsed.findings.some((f) => f.rule === 'deprecated-lambda-runtime'));
  assert.ok(parsed.findings.some((f) => f.rule === 'plaintext-secret-env'));
  assert.ok(parsed.findings.some((f) => f.rule === 'public-api-no-auth'));
  assert.ok(parsed.findings.some((f) => f.rule === 'wildcard-cors'));
});

test('parses sample samconfig.toml and flags unconfirmed deploy and IAM capability', () => {
  const buf = fs.readFileSync(path.join(samplesDir, 'samconfig.toml'));
  const parsed = parseServerlessConfig(buf, 'samconfig.toml');
  assert.equal(parsed.meta.format, 'AWS SAM Config');
  assert.equal(parsed.meta.stackName, 'orders-api-prod');
  assert.ok(parsed.findings.some((f) => f.rule === 'sam-unconfirmed-deploy'));
  assert.ok(parsed.findings.some((f) => f.rule === 'sam-iam-capability'));
});

test('SamViewModel filters and paginates entries and builds audit, diff and matrix exports', () => {
  const sam = parseServerlessConfig(fs.readFileSync(path.join(samplesDir, 'template.yaml')), 'template.yaml');
  const sls = parseServerlessConfig(fs.readFileSync(path.join(samplesDir, 'serverless.yml')), 'serverless.yml');
  const vm = new SamViewModel(sam, 'template.yaml', 1024);
  assert.equal(vm.summary().name, 'template.yaml');
  assert.ok(vm.setFilter({ kind: 'findings' }) > 0);
  assert.ok(vm.setFilter({ text: 'orders' }) > 0);
  assert.ok(vm.detail(1));

  const audit = buildAuditMarkdown([{ fileName: 'template.yaml', parsed: sam }, { fileName: 'serverless.yml', parsed: sls }]);
  assert.match(audit, /AWS SAM & Serverless Security & IAM Audit/);
  const diff = buildDiffMarkdown('template.yaml', sam, 'serverless.yml', sls);
  assert.match(diff, /AWS SAM & Serverless Config Diff/);
  const csv = buildMatrixCsv(sam);
  assert.match(csv, /^line,kind,section,name,target,detail,risk/m);
  const md = buildMatrixMarkdown(sam, 'template.yaml');
  assert.match(md, /AWS SAM & Serverless Matrix/);
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'viewer.js', styleUri: 'viewer.css', title: 'template.yaml', nonce: 'abc123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-abc123'/);
});
