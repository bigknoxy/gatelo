// Package sarif imports SARIF 2.1.0 logs from any tool into model.Finding
// values and writes findings back out as a minimal SARIF 2.1.0 log.
//
// Parse is defensive: every file path is made repo-relative and a path that
// would escape the repo root is dropped, never returned. A URI or path longer
// than 4096 bytes fails the whole parse; the error names the run and result.
//
// A level of a result, rule default or notification that is present (and not
// null) must be exactly "none", "note", "warning" or "error", and a
// "security-severity" in a rule or result property bag must be a number, or a
// string holding one, from 0 to 10; otherwise the parse fails. A finding's
// severity is the highest of three: the one from its effective level, the one
// from the result's security-severity, and the one from the rule's
// security-severity. No candidate lowers the outcome; a higher score in either
// place raises it.
//
// A result's rule is looked up in the driver, or in the tool extension that its
// rule reference names through toolComponent (by index, else by guid, or by name
// when no guid is given). A guid is authoritative: one that names no component,
// or more than one, fails the parse, even when a name is also given. The rules
// of the driver and of every extension have their level and security-severity
// checked, whether or not a result uses them. A toolComponent index past the
// last extension, or below -1, fails the parse; an index of -1 means none. A
// guid or name given with an index must match that extension. A toolComponent
// with no index, guid or name (such as an empty object) fails the parse, and so
// does a name that names no component or more than one. With no index, a guid
// that names one component must also agree with a name given beside it. A
// result whose ruleId and rule.id differ fails, as do ruleIndex and rule.index
// when both are set and differ. A rule index below -1 fails; -1 means absent.
// A rule index (ruleIndex or rule.index) at or past the number of rules in the
// selected component fails with "rule index N is out of range (M rules)". This
// is a deliberate compatibility choice: an explicit index that cannot be
// resolved is never replaced by the id. An id with no index that matches no
// rule is still allowed, and the finding has no rule metadata, because SARIF
// permits a ruleId without descriptors.
//
// A rule index that names a rule with another id fails, unless the result's id
// is that rule's id followed by "/" (a SARIF hierarchical id) and the id has no
// empty segment, and no rule with exactly the result's id exists in the
// component; otherwise the parse fails with "rule index N is rule X, not rule Y".
// When the id names an existing rule other than the indexed one, the parse
// fails with "rule index N is rule X, but rule Y exists".
//
// An id-only lookup that matches multiple descriptors with the same id fails
// with "rule id X names N rules; a rule index is required". An explicit
// in-range rule index may select one of those descriptors. An id with no rule
// of its own and no empty segment is cut at its last "/" and looked up again,
// at most 8 times (maxRuleIDRetries), until it hits or no "/" is left, so
// "A/sub" takes rule "A" when no rule "A/sub" exists; if that shortened id
// names multiple rules, the same ambiguity error applies. An id with an empty
// segment ("/A", "A/", "A//B") gets the exact lookup only, with no retry.
//
// A ruleId, rule.id or rule descriptor id longer than 1024 bytes
// (maxRuleIDBytes) fails the parse. This is checked in checkValues, for results,
// and in checkRule, for descriptors, before any finding is built.
//
// A uriBaseId is "relative to the root" only if it is listed in
// Options.RootBaseIDs and is unresolved: it has no originalUriBaseIds entry, or
// its entry has neither a uri nor a further uriBaseId. Any other such id,
// directly or in a chain of bases, makes the path invalid: a result is skipped
// for its primary location, a related location is dropped and counted, and a
// notification location fails the parse. An entry with an empty uri that names
// a further uriBaseId keeps following the chain.
//
// encoding/json matches object keys without regard to case and lets the last
// one win. So that nothing can be hidden that way, an object that Parse reads
// a value from, at any depth, with two keys for the same field it reads fails
// the parse. This includes "security-severity" in a property bag. Objects
// looked up by id (originalUriBaseIds, message strings, fingerprints) may not
// repeat a key exactly; their keys differing in case are distinct. Keys Parse
// never reads may repeat. Invocations and their contents are checked only with
// Options.Invocations, but a run may never repeat the "invocations" key.
package sarif
