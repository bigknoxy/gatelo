// Package mdsafe is the only way untrusted text enters the Markdown that
// Gatelo posts on a pull request (threat-model E5). Rule messages, rule ids,
// engine names and file paths all come from the analysed code or from
// third-party SARIF, so none of them may add structure, HTML, links, mentions
// or issue references to a comment or a check summary.
//
// A Fragment can only be made by this package: Text for prose, Path for file
// paths, and Trusted for constants of the calling program.
package mdsafe
