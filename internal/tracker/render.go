package tracker

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Platforms a Group can be rendered for.
const (
	PlatformGitHub = "github"
	PlatformADO    = "ado"
)

// Size limits. Titles are capped in runes, bodies in bytes.
const (
	MaxTitleRunes     = 256
	MaxBodyGitHub     = 60000
	MaxBodyADO        = 1000000
	maxFieldRunes     = 512
	maxRunIDRunes     = 128
	maxRenderLocation = MaxGroupLocations
)

// RenderOptions selects the target platform and the run being reported.
type RenderOptions struct {
	Platform string // PlatformGitHub or PlatformADO
	RunURL   string // linked only when it is a plain https URL
	RunID    string
}

const zwj = "\u200d"

var (
	keyRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	markerRe = regexp.MustCompile(`<!-- gatelo-key:([0-9a-f]{64}) -->`)
	// engineMarkerRe also matches a near-miss such as an upper-case ID so
	// ParseEngineMarker can tell a malformed marker from an absent one.
	engineMarkerRe = regexp.MustCompile(`<!-- gatelo-engine:([^ >]*) -->`)
	engineIDRe     = regexp.MustCompile(`^[a-z0-9._-]{1,128}$`)
)

// ValidEngineID reports whether id may appear in an engine marker or tag.
func ValidEngineID(id string) bool { return engineIDRe.MatchString(id) }

// Render builds the tracker title and body for g. The title is plain text. The
// body is markdown for GitHub and HTML for Azure DevOps. Every field of g is
// untrusted and escaped, and the body ends with one hidden marker carrying the
// group key. The marker survives truncation.
func Render(g Group, opts RenderOptions) (title, body string, err error) {
	if !keyRe.MatchString(g.Key) {
		return "", "", errors.New("tracker: group key must be 64 lowercase hex characters")
	}
	var limit int
	switch opts.Platform {
	case PlatformGitHub:
		limit = MaxBodyGitHub
	case PlatformADO:
		limit = MaxBodyADO
	default:
		return "", "", fmt.Errorf("tracker: unknown platform %q", opts.Platform)
	}
	ado := opts.Platform == PlatformADO

	secret := g.Kind == KindSecret
	rawTitle := g.Title
	if secret {
		rawTitle = "Secret (" + g.RuleID + ") in " + g.Path
	}
	title = renderTitle(rawTitle)

	esc := func(s string) string { return escapeField(s, ado) }
	bold := func(s string) string {
		if ado {
			return "<b>" + s + "</b>"
		}
		return "**" + s + "**"
	}
	var blocks []string
	block := func(s string) {
		if ado {
			s = "<p>" + s + "</p>"
		}
		blocks = append(blocks, s)
	}

	noun := "findings"
	if g.Count == 1 {
		noun = "finding"
	}
	count := strconv.Itoa(max(g.Count, 0)) + " " + noun
	if secret {
		block(bold("Rule") + ": " + esc(g.RuleID))
		block(bold("File") + ": " + esc(g.Path))
		block(bold("Count") + ": " + count)
	} else {
		block(bold("Rule") + ": " + esc(g.RuleID) + " (" + esc(g.EngineID) + ")")
		if g.Severity != "" {
			block(bold("Severity") + ": " + esc(fmt.Sprint(g.Severity)))
		}
		block(bold("Count") + ": " + count)
		if g.Path != "" {
			block(bold("File") + ": " + esc(g.Path))
		}
		if len(g.Locations) > 0 {
			var lines []string
			for i, l := range g.Locations {
				if i >= maxRenderLocation {
					break
				}
				loc := esc(l.Path)
				if l.Line > 0 {
					loc += ":" + strconv.Itoa(l.Line)
				}
				if ado {
					lines = append(lines, "<p>"+loc+"</p>")
				} else {
					lines = append(lines, "- "+loc)
				}
			}
			head := bold("Top locations")
			if ado {
				head = "<p>" + head + "</p>"
			}
			blocks = append(blocks, head+"\n"+strings.Join(lines, "\n"))
		}
	}
	if run := renderRun(opts, ado); run != "" {
		block(bold("Last seen") + ": " + run)
	}

	sep := "\n\n"
	if ado {
		sep = "\n"
	}
	marker := "<!-- gatelo-key:" + g.Key + " -->"
	if ValidEngineID(g.EngineID) {
		marker += "\n<!-- gatelo-engine:" + g.EngineID + " -->"
	}
	content := strings.Join(blocks, sep)
	room := limit - len(marker) - len(sep)
	content = cutLines(content, room)
	if content == "" {
		return title, marker, nil
	}
	return title, content + sep + marker, nil
}

// ParseMarker finds the gatelo marker in body. ok is false when there is no
// well-formed marker or when two different keys appear.
func ParseMarker(body string) (key string, ok bool) {
	for _, m := range markerRe.FindAllStringSubmatch(body, -1) {
		if key != "" && m[1] != key {
			return "", false
		}
		key = m[1]
	}
	return key, key != ""
}

// ParseEngineMarker returns the engine ID of the gatelo-engine marker in
// body. ok is false when there is no marker, when the ID is not a normalised
// engine ID, or when two different IDs appear; such an item is never closed
// for a missing key.
func ParseEngineMarker(body string) (id string, ok bool) {
	for _, m := range engineMarkerRe.FindAllStringSubmatch(body, -1) {
		if !ValidEngineID(m[1]) || (id != "" && m[1] != id) {
			return "", false
		}
		id = m[1]
	}
	return id, id != ""
}

// RenderClosed builds the body written when an item is closed because its
// finding is no longer detected. It keeps both markers so the item is still
// listed and can be reopened. reason is escaped. The title is left to the
// backend (it is not changed).
func RenderClosed(key, engineID, reason string, opts RenderOptions) (body string, err error) {
	if !keyRe.MatchString(key) {
		return "", errors.New("tracker: key must be 64 lowercase hex characters")
	}
	var ado bool
	switch opts.Platform {
	case PlatformGitHub:
	case PlatformADO:
		ado = true
	default:
		return "", fmt.Errorf("tracker: unknown platform %q", opts.Platform)
	}
	line := "Closed by gatelo run"
	if run := renderRun(opts, ado); run != "" {
		line += " " + run
	}
	line += ": no longer detected. " + escapeField(reason, ado)
	if ado {
		line = "<p>" + line + "</p>"
	}
	marker := "<!-- gatelo-key:" + key + " -->"
	if ValidEngineID(engineID) {
		marker += "\n<!-- gatelo-engine:" + engineID + " -->"
	}
	sep := "\n\n"
	if ado {
		sep = "\n"
	}
	return line + sep + marker, nil
}

// renderTitle makes plain single-line text of at most MaxTitleRunes runes.
func renderTitle(s string) string {
	s = strings.Join(strings.Fields(cleanText(s)), " ")
	if s == "" {
		s = "Gatelo finding"
	}
	r := []rune(s)
	if len(r) > MaxTitleRunes {
		s = strings.TrimRight(string(r[:MaxTitleRunes-1]), " ") + "…"
	}
	return s
}

// cleanText replaces invalid UTF-8, drops control and format characters
// (including bidi overrides and zero-width characters) and maps every
// whitespace run, newline and tab included, to one space.
func cleanText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			b.WriteRune('\uFFFD')
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r):
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeField makes one untrusted value safe inline. It is capped, cleaned,
// and then escaped. For HTML only the HTML specials need escaping. For
// markdown every ASCII punctuation mark that carries meaning is
// backslash-escaped and the HTML specials become entities, so "<!--" and "-->"
// cannot form. For both, "@" and "#" are followed by a zero-width joiner so
// they cannot start a mention or an issue reference.
func escapeField(s string, html bool) string {
	s = strings.Join(strings.Fields(cleanText(s)), " ")
	if r := []rune(s); len(r) > maxFieldRunes {
		s = string(r[:maxFieldRunes]) + "…"
	}
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		case '@':
			b.WriteString("@" + zwj)
		case '#':
			if !html {
				b.WriteByte('\\')
			}
			b.WriteString("#" + zwj)
		case '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '+', '-', '.', '!', '|', '~', ':':
			if !html {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// renderRun returns the last-seen run text, linking only a plain https URL.
func renderRun(opts RenderOptions, ado bool) string {
	id := opts.RunID
	if r := []rune(id); len(r) > maxRunIDRunes {
		id = string(r[:maxRunIDRunes])
	}
	label := escapeField(id, ado)
	link := safeHTTPS(opts.RunURL)
	switch {
	case link == "":
		return label
	case label == "":
		label = "run"
	}
	if ado {
		return `<a href="` + strings.ReplaceAll(link, "&", "&amp;") + `">` + label + `</a>`
	}
	return "[" + label + "](" + link + ")"
}

// safeHTTPS returns raw when it is an absolute https URL made only of
// characters that need no escaping in markdown or an HTML attribute. It
// returns "" otherwise.
func safeHTTPS(raw string) string {
	if raw == "" || len(raw) > 2048 {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("-._~:/?#[]!$&*+,;=%", c) >= 0
		if !ok {
			return ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	return raw
}

// cutLines shortens s to at most room bytes on a line boundary, so no tag or
// list item is left half written.
func cutLines(s string, room int) string {
	if len(s) <= room {
		return s
	}
	if room < 0 {
		return ""
	}
	s = s[:room]
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return ""
}

// EscapeMarkdown makes one untrusted value safe inline in markdown (capped,
// cleaned, punctuation escaped, HTML specials entity-encoded, @ and # defused).
func EscapeMarkdown(s string) string { return escapeField(s, false) }

// RenderTitleText makes plain single-line title text of at most MaxTitleRunes.
func RenderTitleText(s string) string { return renderTitle(s) }

// SafeHTTPSURL returns raw when it is a plain absolute https URL that needs no
// escaping, else "".
func SafeHTTPSURL(raw string) string { return safeHTTPS(raw) }

// CutLines shortens s to at most room bytes on a line boundary.
func CutLines(s string, room int) string { return cutLines(s, room) }
