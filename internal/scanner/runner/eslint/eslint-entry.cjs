'use strict';
// Gatelo ESLint entry. Embedded in the gatelo binary and run by the Node
// launch bootstrap, which confines module resolution to the engine install.
//
// argv: [node, <this file>, <root>, <output file>]
// stdin: {"files":[{"path":"<relative path>","text":"<source>"}]}
//
// The entry never opens the tree: gatelo read each file itself, without
// following links, and sends the bytes here. The tree cannot swap a file for a
// link between the check and the read.
//
// Output and stderr are bounded: each result carries only the path, the
// messages (rule, severity, text, position) and the rule of each suppressed
// message, never the source or a fix's output; stderr carries a fixed message
// and nothing from the tree, from a stack, or from an error.
//
// The scan is configured here and nowhere else. The analysed tree can neither
// run code nor change the rules:
//  - overrideConfigFile: true means no eslint.config.* is looked up, so a
//    repository's JavaScript config, and any plugin it names, is never loaded;
//  - allowInlineConfig: false and noInlineConfig mean eslint-disable and
//    "/* eslint ... */" comments have no effect;
//  - ignore: false means no ignore pattern applies;
//  - the files come from stdin, and each one is linted as text, so no
//    glob is ever expanded against the tree.
// Type-aware rules are off: they would load the repository's tsconfig.json.
// no-undef is off because the global variables of the code's environment are
// not known; it is a correctness rule, not a security rule.
const fs = require('fs');
const path = require('path');
const { ESLint } = require('eslint');
const js = require('@eslint/js');
const tseslint = require('typescript-eslint');

const TS = ['**/*.ts', '**/*.tsx', '**/*.mts', '**/*.cts'];
const ALL = ['**/*.js', '**/*.cjs', '**/*.mjs', '**/*.jsx', ...TS];

// ESLint warns on stderr when the tree has a .eslintignore, which it no longer
// reads. The file is the tree's, so it must not fail the run. Any other warning
// reaches stderr as a fixed line, where the adapter fails the run on it.
process.removeAllListeners('warning');
process.on('warning', (w) => {
  if (w.name !== 'ESLintIgnoreWarning') process.stderr.write('gatelo eslint: a node warning was raised\n');
});

function fail(msg) {
  process.stderr.write('gatelo eslint: ' + msg + '\n');
  process.exit(1);
}

process.on('uncaughtException', () => fail('internal error'));
process.on('unhandledRejection', () => fail('internal error'));

function config(jsSourceType) {
  return [
    { files: ALL, linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'off' } },
    { ...js.configs.recommended, files: ALL },
    ...tseslint.configs.recommended.map((c) => ({ ...c, files: TS })),
    {
      files: ['**/*.js', '**/*.jsx'],
      languageOptions: { ecmaVersion: 'latest', sourceType: jsSourceType, parserOptions: { ecmaFeatures: { jsx: true } } },
    },
    { files: ['**/*.mjs'], languageOptions: { ecmaVersion: 'latest', sourceType: 'module', parserOptions: { ecmaFeatures: { jsx: true } } } },
    { files: ['**/*.cjs'], languageOptions: { ecmaVersion: 'latest', sourceType: 'commonjs', parserOptions: { ecmaFeatures: { jsx: true } } } },
    { files: ['**/*.tsx'], languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } } } },
    // The recommended set leaves out the core rules that flag dynamic code
    // evaluation; they are on at the same severity as the recommended errors.
    { files: ALL, rules: { 'no-undef': 'off', 'no-eval': 'error', 'no-implied-eval': 'error', 'no-new-func': 'error' } },
  ];
}

function engine(root, jsSourceType) {
  return new ESLint({
    cwd: root,
    overrideConfigFile: true,
    overrideConfig: config(jsSourceType),
    allowInlineConfig: false,
    ignore: false,
    warnIgnored: true,
    errorOnUnmatchedPattern: false,
    cache: false,
  });
}

const fatal = (r) => r.messages.some((m) => m.fatal);

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

// slim keeps what gatelo reads and nothing else.
function slim(r) {
  return {
    filePath: r.filePath,
    messages: r.messages.map((m) =>
      m.fatal
        ? { ruleId: null, fatal: true, severity: m.severity, line: m.line, column: m.column }
        : {
            ruleId: m.ruleId,
            severity: m.severity,
            message: m.message,
            line: m.line,
            column: m.column,
            endLine: m.endLine,
            endColumn: m.endColumn,
          },
    ),
    suppressedMessages: (r.suppressedMessages || []).map((m) => ({ ruleId: m.ruleId })),
  };
}

async function main() {
  const [root, out] = process.argv.slice(2);
  if (!root || !out) fail('usage: <root> <output>');
  let files;
  try {
    files = JSON.parse(await readStdin()).files;
  } catch {
    fail('cannot read the input');
  }
  if (!Array.isArray(files)) fail('the input has no files list');

  const module = engine(root, 'module');
  let script = null;
  const results = [];
  for (const f of files) {
    if (!f || typeof f.path !== 'string' || typeof f.text !== 'string') fail('a malformed input file');
    const abs = path.resolve(root, f.path);
    // Gatelo matches extensions in any case; the config globs do not, so the
    // file is linted under a lowercase extension and reported under its own name.
    const as = abs.replace(/\.[^./\\]*$/, (e) => e.toLowerCase());
    const code = f.text.replace(/^\ufeff/, '');
    let r = (await module.lintText(code, { filePath: as }))[0];
    // A .js file may be a script: retry as one when it does not parse as a module.
    if (fatal(r) && /\.jsx?$/i.test(f.path)) {
      script = script || engine(root, 'script');
      const s = (await script.lintText(code, { filePath: as }))[0];
      if (!fatal(s)) r = s;
    }
    results.push({ ...slim(r), filePath: abs });
  }
  fs.writeFileSync(out, JSON.stringify(results));
}

main().catch(() => fail('internal error'));
