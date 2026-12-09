'use strict';
// Gatelo Node launch bootstrap. Embedded in the gatelo binary and written
// by the runner into the private directory of each Node launch.
//
// argv: [node, <this file>, <install root>, <entry>, adapter arguments...]
//
// Node finds modules by walking up from the requiring file. The engine cache
// lies under the user's home directory, so that walk would load
// $HOME/node_modules and every other ancestor node_modules. This confines
// CommonJS resolution to node_modules directories at or below the install root,
// then, for every module loaded, requires its real path to lie inside the root
// (this does not cover ES module imports, which the entry must not use; the
// entry itself must be CommonJS), then starts the entry with an argv as if node had been given it directly.
// An entry that is part of the gatelo binary lies in a private temporary
// directory outside the install; its own directory (and only that one outside
// the root) resolves to <root>/node_modules, so it reaches the packages of its
// install and nothing else.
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

const entryDirs = new Set([path.dirname(path.resolve(entry))]);
try { entryDirs.add(fs.realpathSync(path.dirname(entry))); } catch (e) { /* the entry is checked by node */ }

Module._nodeModulePaths = function (from) {
  const out = [];
  let dir = path.resolve(from);
  if (!inside(dir)) return entryDirs.has(dir) ? [path.join(root, 'node_modules')] : [];
  while (inside(dir)) {
    if (path.basename(dir) !== 'node_modules') out.push(path.join(dir, 'node_modules'));
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return out;
};
Module.globalPaths = [];

// Resolution by search path is not the only way out of the install: an absolute
// or relative request, or a symlink inside the install, can name a file
// elsewhere. Whatever way a request was resolved, the real path of the file
// must lie inside the install, or be the entry itself, or the load fails.
let entryReal = null;
try { entryReal = fs.realpathSync(path.resolve(entry)); } catch (e) { /* node reports the entry */ }
const resolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
  const filename = resolveFilename.call(this, request, parent, isMain, options);
  if (Module.isBuiltin(filename)) return filename;
  let real;
  try { real = fs.realpathSync(filename); } catch (e) { real = null; }
  if (real === null || !(inside(real) || real === entryReal)) {
    throw new Error('gatelo bootstrap: a module resolves outside the install');
  }
  return filename;
};
// The paths node computed for the bootstrap itself lie outside the root.
if (require.main) require.main.paths = [];

process.argv = [process.argv[0], entry].concat(process.argv.slice(4));
Module.runMain();
