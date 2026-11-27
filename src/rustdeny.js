'use strict';
// Offline parser and static auditor for deny.toml, rust-toolchain.toml, clippy.toml, Cross.toml and .cargo/config.toml.
// Zero network calls, zero CLI execution, plain JavaScript.

function stripComment(line) {
  let inS = false;
  let inD = false;
  let esc = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (esc) { esc = false; continue; }
    if (inD && ch === '\\') { esc = true; continue; }
    if (!inS && ch === '"') { inD = !inD; continue; }
    if (!inD && ch === "'") { inS = !inS; continue; }
    if (!inS && !inD && ch === '#') return line.slice(0, i);
  }
  return line;
}

function parseTomlValue(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let cur = '';
    let inS = false;
    let inD = false;
    let depth = 0;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (!inS && ch === '"' && inner[i - 1] !== '\\') inD = !inD;
      else if (!inD && ch === "'") inS = !inS;
      else if (!inS && !inD && (ch === '[' || ch === '{')) depth += 1;
      else if (!inS && !inD && (ch === ']' || ch === '}')) depth -= 1;
      if (!inS && !inD && depth === 0 && ch === ',') {
        const v = cur.trim();
        if (v) items.push(parseTomlValue(v));
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) items.push(parseTomlValue(cur.trim()));
    return items;
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    const parts = inner.split(',');
    for (const p of parts) {
      const eq = p.indexOf('=');
      if (eq > 0) {
        const k = p.slice(0, eq).trim().replace(/^["']|["']$/g, '');
        const v = p.slice(eq + 1).trim();
        obj[k] = parseTomlValue(v);
      }
    }
    return obj;
  }
  return s;
}

function parseTomlEntries(text) {
  const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
  const entries = [];
  let section = 'root';
  let i = 0;
  while (i < lines.length) {
    const lineNo = i + 1;
    const clean = stripComment(lines[i]).trim();
    if (!clean) { i += 1; continue; }
    const secMatch = clean.match(/^\[{1,2}\s*([^\]]+)\s*\]{1,2}$/);
    if (secMatch) {
      section = secMatch[1].trim().replace(/^["']|["']$/g, '');
      i += 1;
      continue;
    }
    const eq = clean.indexOf('=');
    if (eq > 0) {
      const key = clean.slice(0, eq).trim().replace(/^["']|["']$/g, '');
      let valStr = clean.slice(eq + 1).trim();
      const rawLines = [lines[i]];
      let openBrackets = (valStr.match(/\[/g) || []).length - (valStr.match(/\]/g) || []).length;
      let openBraces = (valStr.match(/\{/g) || []).length - (valStr.match(/\}/g) || []).length;
      while ((openBrackets > 0 || openBraces > 0) && i + 1 < lines.length) {
        i += 1;
        rawLines.push(lines[i]);
        const nextClean = stripComment(lines[i]).trim();
        valStr += ' ' + nextClean;
        openBrackets += (nextClean.match(/\[/g) || []).length - (nextClean.match(/\]/g) || []).length;
        openBraces += (nextClean.match(/\{/g) || []).length - (nextClean.match(/\}/g) || []).length;
      }
      const value = parseTomlValue(valStr);
      entries.push({
        line: lineNo,
        section,
        key,
        value,
        raw: rawLines.join('\n'),
      });
    }
    i += 1;
  }
  return { entries, totalLines: lines.length };
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base.includes('deny.toml')) return { format: 'cargo-deny Policy', kind: 'deny' };
  if (base.includes('rust-toolchain')) return { format: 'Rust Toolchain Config', kind: 'toolchain' };
  if (base.includes('clippy.toml')) return { format: 'Clippy Config', kind: 'clippy' };
  if (base.includes('cross.toml')) return { format: 'Cross Build Config', kind: 'cross' };
  if (base.includes('config.toml')) return { format: 'Cargo Config', kind: 'cargo' };
  const lower = String(text || '').toLowerCase();
  if (lower.includes('[advisories]') || lower.includes('[licenses]') || lower.includes('[bans]')) {
    return { format: 'cargo-deny Policy', kind: 'deny' };
  }
  if (lower.includes('[toolchain]')) return { format: 'Rust Toolchain Config', kind: 'toolchain' };
  return { format: 'Rust TOML Config', kind: 'cargo' };
}

function formatVal(v) {
  if (Array.isArray(v)) {
    return v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ');
  }
  if (v && typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function parseRustConfig(input, fileName = 'deny.toml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const meta = detectFormat(fileName, text);
  const { entries, totalLines } = parseTomlEntries(text);

  const rows = [];
  const policyItems = [];
  const toolchainItems = [];
  const hygieneItems = [];
  const findings = [];

  const addFinding = (line, severity, rule, target, message, rowRef) => {
    const f = { line, severity, rule, target, message };
    findings.push(f);
    if (rowRef) {
      rowRef.findings.push(f);
      if (severity === 'error') rowRef.errorCount += 1;
      else rowRef.warningCount += 1;
      rowRef.risk = rowRef.errorCount > 0 ? 'high' : rowRef.warningCount > 0 ? 'medium' : 'low';
    }
    hygieneItems.push({ line, check: rule, target, status: severity, detail: message });
  };

  let hasMsrv = false;
  let hasLicenseAllow = false;

  entries.forEach((e, idx) => {
    const secLow = e.section.toLowerCase();
    const keyLow = e.key.toLowerCase();
    const valStr = formatVal(e.value);
    const valLow = valStr.toLowerCase();

    const isPolicy = meta.kind === 'deny' || secLow.startsWith('advisories') || secLow.startsWith('licenses') || secLow.startsWith('bans') || secLow.startsWith('sources');
    const rowKind = isPolicy ? 'policy' : 'toolchain';
    const badge = isPolicy
      ? (secLow.includes('license') ? 'LICENSE' : secLow.includes('advis') ? 'ADVISORY' : secLow.includes('ban') ? 'BAN' : 'SOURCE')
      : (meta.kind === 'clippy' ? 'CLIPPY' : meta.kind === 'cross' ? 'CROSS' : meta.kind === 'toolchain' ? 'TOOLCHAIN' : 'CARGO');

    const row = {
      index: idx + 1,
      line: e.line,
      name: e.key,
      scope: e.section,
      kind: rowKind,
      value: valStr,
      badge,
      risk: 'low',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: e.raw,
      attrs: { section: e.section, key: e.key, value: e.value, format: meta.format },
    };

    if (keyLow === 'msrv') hasMsrv = true;
    if (secLow === 'licenses' && keyLow === 'allow' && Array.isArray(e.value) && e.value.length > 0) hasLicenseAllow = true;

    // Static hygiene & security checks
    if (secLow === 'advisories' && keyLow === 'vulnerability' && valLow === 'allow') {
      addFinding(e.line, 'error', 'advisory-vulnerability-allow', `${e.section}.${e.key}`, 'Known security vulnerabilities are set to "allow" instead of "deny".', row);
    }
    if (secLow === 'advisories' && keyLow === 'yanked' && valLow === 'allow') {
      addFinding(e.line, 'warning', 'advisory-yanked-allow', `${e.section}.${e.key}`, 'Yanked crates are allowed; set yanked = "deny" or "warn".', row);
    }
    if (secLow === 'advisories' && keyLow === 'ignore' && Array.isArray(e.value) && e.value.length > 0) {
      addFinding(e.line, 'warning', 'advisory-ignored-list', `${e.section}.${e.key}`, `${e.value.length} advisory ID(s) are explicitly ignored; verify expiry and remediation.`, row);
    }
    if (secLow === 'licenses' && keyLow === 'unlicensed' && valLow === 'allow') {
      addFinding(e.line, 'error', 'license-unlicensed-allow', `${e.section}.${e.key}`, 'Unlicensed crates are allowed; set unlicensed = "deny" for compliance.', row);
    }
    if (secLow === 'bans' && keyLow === 'wildcards' && valLow === 'allow') {
      addFinding(e.line, 'error', 'bans-wildcards-allow', `${e.section}.${e.key}`, 'Wildcard version dependencies (*) are allowed; set wildcards = "deny".', row);
    }
    if (secLow === 'sources' && (keyLow === 'unknown-registry' || keyLow === 'unknown-git') && valLow === 'allow') {
      addFinding(e.line, 'error', `sources-${keyLow}-allow`, `${e.section}.${e.key}`, `${keyLow} is set to "allow"; untrusted crate sources should be denied.`, row);
    }
    if (keyLow === 'channel' && valLow === 'nightly') {
      addFinding(e.line, 'warning', 'toolchain-unpinned-nightly', `${e.section}.${e.key}`, 'Unpinned "nightly" channel drifts daily; pin a dated nightly (e.g. nightly-2026-11-01) or stable version.', row);
    }
    if (keyLow === 'image' && /:latest\b/i.test(valStr)) {
      addFinding(e.line, 'warning', 'cross-unpinned-image', `${e.section}.${e.key}`, 'Cross container image uses mutable :latest tag; pin a specific version or digest.', row);
    }
    if (/http:\/\//i.test(valStr) && !/localhost|127\.0\.0\.1/.test(valStr)) {
      addFinding(e.line, 'error', 'plaintext-http-registry', `${e.section}.${e.key}`, 'Plaintext http:// URL detected in Rust config; use https://.', row);
    }
    if ((keyLow === 'token' || keyLow.includes('secret')) && valStr.length > 4 && !valStr.startsWith('$')) {
      addFinding(e.line, 'error', 'inline-registry-token', `${e.section}.${e.key}`, 'Inline token or secret detected in config file; move credentials to environment variables.', row);
    }

    const status = row.errorCount > 0 ? 'error' : row.warningCount > 0 ? 'warning' : 'ok';
    const item = {
      line: e.line,
      group: e.section,
      name: e.key,
      value: valStr,
      status,
      detail: row.findings.length ? row.findings[0].message : `Configured in [${e.section}]`,
    };
    if (isPolicy) policyItems.push(item);
    else toolchainItems.push(item);

    rows.push(row);
  });

  if (meta.kind === 'clippy' && !hasMsrv && entries.length > 0) {
    addFinding(1, 'warning', 'clippy-missing-msrv', 'clippy.toml', 'No msrv key set in clippy.toml; Clippy may suggest syntax incompatible with older Rust versions.', null);
  }
  if (meta.kind === 'deny' && !hasLicenseAllow && entries.length > 0) {
    addFinding(1, 'warning', 'deny-missing-license-allow', 'licenses.allow', 'No [licenses] allow list defined; explicitly enumerate approved SPDX licenses.', null);
  }

  if (hygieneItems.length === 0) {
    hygieneItems.push({ line: 1, check: 'baseline-clean', target: fileName, status: 'ok', detail: 'No risky cargo-deny, toolchain, Clippy or Cargo config findings detected.' });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta,
    totalLines,
    rows,
    policyItems,
    toolchainItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      policyCount: policyItems.length,
      toolchainCount: toolchainItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvEscape(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const lines = ['# Rust Policy & Toolchain Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const item of entries) {
    const p = item.parsed;
    totalErrors += p.stats.findingErrors;
    totalWarnings += p.stats.findingWarnings;
    lines.push(`## ${item.fileName} (${p.meta.format})`);
    lines.push(`- Entries: ${p.stats.rowCount} | Policy: ${p.stats.policyCount} | Toolchain: ${p.stats.toolchainCount} | Errors: ${p.stats.findingErrors} | Warnings: ${p.stats.findingWarnings}`);
    lines.push('');
    if (p.findings.length) {
      lines.push('| Line | Severity | Rule | Target | Message |');
      lines.push('| ---: | --- | --- | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
    } else {
      lines.push('No static findings.');
    }
    lines.push('');
  }
  lines.splice(2, 0, `Audited ${entries.length} file(s): **${totalErrors} error(s)**, **${totalWarnings} warning(s)**.`, '');
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const mapOf = (p) => new Map(p.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const lMap = mapOf(leftParsed);
  const rMap = mapOf(rightParsed);
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  const lines = [
    `# Rust Config Diff: ${leftName} vs ${rightName}`,
    '',
    '| Key | Status | Baseline | Comparison |',
    '| --- | --- | --- | --- |',
  ];
  let changed = 0;
  for (const k of keys) {
    const lv = lMap.get(k);
    const rv = rMap.get(k);
    if (lv === rv) continue;
    changed += 1;
    const st = lv === undefined ? 'ADDED' : rv === undefined ? 'REMOVED' : 'CHANGED';
    lines.push(`| \`${k}\` | ${st} | \`${lv == null ? '—' : lv}\` | \`${rv == null ? '—' : rv}\` |`);
  }
  if (!changed) lines.push('| *(identical)* | SAME | — | — |');
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = ['line', 'type', 'section', 'key', 'value', 'errors', 'warnings'].join(',');
  const body = parsed.rows.map((r) => [
    r.line,
    csvEscape(r.badge),
    csvEscape(r.scope),
    csvEscape(r.name),
    csvEscape(r.value),
    r.errorCount,
    r.warningCount,
  ].join(','));
  return [header, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Rust Config Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Entries: ${parsed.stats.rowCount}`,
    `- Findings: ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`,
    '',
    '| Line | Type | Section | Key | Value | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    const st = r.errorCount > 0 ? `${r.errorCount} err` : r.warningCount > 0 ? `${r.warningCount} warn` : 'ok';
    lines.push(`| ${r.line} | ${r.badge} | \`${r.scope}\` | \`${r.name}\` | \`${r.value}\` | ${st} |`);
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parseRustConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
