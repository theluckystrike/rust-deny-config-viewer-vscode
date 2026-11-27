'use strict';
module.exports = {
  prefix: 'zovoRustdeny',
  triesKey: 'zovoRustdeny.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditRustPolicy', title: 'Audit Rust policy & toolchain', command: 'zovoRustdeny.auditRustPolicy' },
    { id: 'diffRustConfigs', title: 'Compare two Rust configs', command: 'zovoRustdeny.diffRustConfigs' },
    { id: 'exportRustInventory', title: 'Export Rust config inventory', command: 'zovoRustdeny.exportRustInventory' },
  ],
};
