'use strict';
// Gatelo Node launch bootstrap. Embedded in the gatelo binary and written
// beside the engine install by the runner, which checks its SHA-256 first.
//
// argv: [node, <this file>, <install root>, <entry>, adapter arguments...]
//
// Node finds modules by walking up from the requiring file. The engine cache
// lies under the user's home directory, so that walk would load
// $HOME/node_modules and every other ancestor node_modules. This confines
// CommonJS resolution to node_modules directories at or below the install root,
// then starts the entry with an argv as if node had been given it directly.
const Module = require('module');
const path = require('path');
const fs = require('fs');

if (process.argv.length < 4) {
  process.stderr.write('gatelo bootstrap: missing root or entry\n');
  process.exit(2);
}
const root = fs.realpathSync(process.argv[2]);
const entry = process.argv[3];
const ext = path.extname(entry);
if (ext !== '.js' && ext !== '.cjs') {
  // An ES module is resolved by a loader that this does not confine.
  process.stderr.write('gatelo bootstrap: the entry must be a CommonJS file (.js or .cjs)\n');
  process.exit(2);
}

const inside = (d) => d === root || d.startsWith(root + path.sep);

Module._nodeModulePaths = function (from) {
  const out = [];
  let dir = path.resolve(from);
  while (inside(dir)) {
    if (path.basename(dir) !== 'node_modules') out.push(path.join(dir, 'node_modules'));
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return out;
};
Module.globalPaths = [];
// The paths node computed for the bootstrap itself lie outside the root.
if (require.main) require.main.paths = [];

process.argv = [process.argv[0], entry].concat(process.argv.slice(4));
Module.runMain();
