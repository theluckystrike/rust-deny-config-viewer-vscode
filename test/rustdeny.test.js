'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseRustConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/rustdeny');
const { RustConfigViewModel } = require('../src/view');
const { editorHtml } = require('../src/html');

test('parses sample deny.toml and flags wildcards/unknown-git/yanked', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'deny.toml'));
  const parsed = parseRustConfig(buf, 'deny.toml');
  assert.equal(parsed.meta.format, 'cargo-deny Policy');
  assert.ok(parsed.rows.length >= 10);
  assert.ok(parsed.stats.policyCount >= 10);
  assert.ok(parsed.findings.some((f) => f.rule === 'bans-wildcards-allow'));
  assert.ok(parsed.findings.some((f) => f.rule === 'sources-unknown-git-allow'));
  assert.ok(parsed.findings.some((f) => f.rule === 'advisory-yanked-allow'));
  assert.ok(parsed.findings.some((f) => f.rule === 'advisory-ignored-list'));
});

test('parses sample rust-toolchain.toml cleanly', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'rust-toolchain.toml'));
  const parsed = parseRustConfig(buf, 'rust-toolchain.toml');
  assert.equal(parsed.meta.format, 'Rust Toolchain Config');
  assert.equal(parsed.stats.findingErrors, 0);
  assert.equal(parsed.stats.findingWarnings, 0);
  assert.ok(parsed.stats.toolchainCount >= 4);
});

test('flags unpinned nightly, missing msrv, latest Cross image, and plaintext http', () => {
  const tc = parseRustConfig('[toolchain]\nchannel = "nightly"\n', 'rust-toolchain.toml');
  assert.ok(tc.findings.some((f) => f.rule === 'toolchain-unpinned-nightly'));

  const clip = parseRustConfig('cognitive-complexity-threshold = 25\n', 'clippy.toml');
  assert.ok(clip.findings.some((f) => f.rule === 'clippy-missing-msrv'));

  const cross = parseRustConfig('[target.aarch64-unknown-linux-gnu]\nimage = "ghcr.io/cross-rs/aarch64:latest"\n', 'Cross.toml');
  assert.ok(cross.findings.some((f) => f.rule === 'cross-unpinned-image'));

  const cargo = parseRustConfig('[registries.internal]\nindex = "http://crates.corp.local/index"\ntoken = "ghp_secret12345"\n', 'config.toml');
  assert.ok(cargo.findings.some((f) => f.rule === 'plaintext-http-registry'));
  assert.ok(cargo.findings.some((f) => f.rule === 'inline-registry-token'));
});

test('RustConfigViewModel filters by kind and text and returns detail', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'deny.toml'));
  const vm = new RustConfigViewModel(parseRustConfig(buf, 'deny.toml'), 'deny.toml', buf.length);
  assert.ok(vm.totalCount() >= 10);
  const fCount = vm.setFilter({ kind: 'findings' });
  assert.ok(fCount >= 3);
  const tCount = vm.setFilter({ text: 'wildcards' });
  assert.equal(tCount, 1);
  const det = vm.detail(1);
  assert.ok(det && det.name);
});

test('builders produce audit, diff, csv and markdown inventory', () => {
  const d1 = parseRustConfig(fs.readFileSync(path.join(__dirname, '..', 'samples', 'deny.toml')), 'deny.toml');
  const d2 = parseRustConfig('[bans]\nwildcards = "deny"\n', 'deny.toml');
  const audit = buildAuditMarkdown([{ fileName: 'deny.toml', parsed: d1 }]);
  assert.ok(audit.includes('Rust Policy & Toolchain Security Audit'));
  const diff = buildDiffMarkdown('deny.toml', d1, 'deny.prod.toml', d2);
  assert.ok(diff.includes('CHANGED') || diff.includes('REMOVED'));
  const csv = buildInventoryCsv(d1);
  assert.ok(csv.startsWith('line,type,section,key,value,errors,warnings'));
  const md = buildInventoryMarkdown(d1, 'deny.toml');
  assert.ok(md.includes('Rust Config Inventory: deny.toml'));
});

test('editorHtml emits strict CSP nonce and footer', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'viewer.js', styleUri: 'viewer.css', title: 'deny.toml' });
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes('zovoRustdeny'));
});
