package cli

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A form is an entry as text, the way edit shows it in an editor:
//
//	# comment lines, only at the top
//	the password
//	username: alice
//	url: https://example.com
//	Custom field: value
//
//	notes, verbatim, to the end
//
// Every value is written in whichever of three forms keeps it exact through an
// editor: plain (the rest of the line), quoted (Go string syntax, for leading
// or trailing spaces, tabs and other control characters) or a heredoc (<<END,
// for several lines). Keys that could be mistaken for something else are
// quoted the same way.
type form struct {
	password string
	fields   []formField
	notes    string
}

// formField is one "key: value" line. A quoted key is always a custom field,
// even when it reads like one of the keys edit gives meaning to.
type formField struct {
	key    string
	quoted bool
	value  string
	line   int
}

// reservedKeys are the keys a form gives meaning to. A custom field whose name
// matches one, in any case, is written with its key quoted.
var reservedKeys = map[string]bool{
	"username": true, "url": true, "tags": true, "otp": true, "expires": true,
	"title": true, "password": true, "notes": true,
}

func isReserved(key string) bool { return reservedKeys[strings.ToLower(key)] }

// looksLikeField matches a first line that is probably a field line left
// where the password should be, which is what deleting the password line in an
// editor produces.
var looksLikeField = regexp.MustCompile(`(?i)^\s*(username|url|tags|otp|expires)\s*:`)

func (f form) String() string {
	var b strings.Builder
	writeValue(&b, f.password, true)
	for _, field := range f.fields {
		if field.quoted || keyNeedsQuotes(field.key) {
			b.WriteString(strconv.Quote(field.key))
		} else {
			b.WriteString(field.key)
		}
		b.WriteString(":")
		if field.value != "" {
			b.WriteString(" ")
		}
		writeValue(&b, field.value, false)
	}
	if f.notes != "" {
		b.WriteString("\n")
		b.WriteString(f.notes)
		b.WriteString("\n")
	}
	return b.String()
}

func keyNeedsQuotes(key string) bool {
	if key == "" || key[0] == '"' || key[0] == '#' || strings.Contains(key, ":") {
		return true
	}
	return !plainSafe(key)
}

// writeValue writes a value and the newline after it. An empty password is
// written as "" so that a missing first line is noticed rather than read as
// one.
func writeValue(b *strings.Builder, v string, isPassword bool) {
	switch {
	case v == "" && isPassword:
		b.WriteString(`""`)
	case v == "":
	case plainSafe(v) && !strings.HasPrefix(v, `"`) && !strings.HasPrefix(v, "<<") &&
		!(isPassword && (strings.HasPrefix(v, "#") || looksLikeField.MatchString(v))):
		b.WriteString(v)
	case heredocSafe(v):
		tag := heredocTag(v)
		b.WriteString("<<" + tag + "\n")
		b.WriteString(v)
		b.WriteString("\n" + tag)
	default:
		b.WriteString(strconv.Quote(v))
	}
	b.WriteString("\n")
}

// plainSafe reports whether a value survives being the rest of a line: no
// surrounding whitespace for an editor to trim, and nothing an editor might
// rewrite.
func plainSafe(v string) bool {
	if v == "" || !utf8.ValidString(v) {
		return false
	}
	first, _ := utf8.DecodeRuneInString(v)
	last, _ := utf8.DecodeLastRuneInString(v)
	if unicode.IsSpace(first) || unicode.IsSpace(last) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return false
		}
	}
	return true
}

// heredocSafe reports whether a multiline value can be written line by line:
// every line plain enough to survive an editor, apart from leading spaces.
func heredocSafe(v string) bool {
	if !strings.Contains(v, "\n") || !utf8.ValidString(v) {
		return false
	}
	for line := range strings.SplitSeq(v, "\n") {
		if strings.TrimRightFunc(line, unicode.IsSpace) != line {
			return false
		}
		for _, r := range line {
			if unicode.IsControl(r) || r == ' ' || r == ' ' {
				return false
			}
		}
	}
	return true
}

// heredocTag picks a terminator that does not occur as a line of the value.
func heredocTag(v string) string {
	lines := map[string]bool{}
	for line := range strings.SplitSeq(v, "\n") {
		lines[line] = true
	}
	tag := "END"
	for n := 2; lines[tag]; n++ {
		tag = "END" + strconv.Itoa(n)
	}
	return tag
}

// formError is a problem with a form, located so the user can find it.
type formError struct {
	line int
	msg  string
}

func (e *formError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

func errorAt(line int, format string, args ...any) error {
	return &formError{line: line, msg: fmt.Sprintf(format, args...)}
}

// parseForm reads a form back. It is strict: anything it cannot read exactly is
// an error, never a guess.
func parseForm(text string) (form, error) {
	// An editor that saves with CRLF line endings does it to every line, and
	// the first line is never written with a carriage return of its own.
	if first, _, _ := strings.Cut(text, "\n"); strings.HasSuffix(first, "\r") {
		text = strings.ReplaceAll(text, "\r\n", "\n")
	}

	lines := strings.Split(text, "\n")
	// The newline that ends the file is not a line of its own.
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}

	var f form
	i := 0
	for i < len(lines) && strings.HasPrefix(lines[i], "#") {
		i++
	}
	if i == len(lines) {
		return f, errorAt(i+1, "no password line; write \"\" for an empty password")
	}

	first := lines[i]
	switch {
	case strings.TrimSpace(first) == "":
		return f, errorAt(i+1, "the first line is the password; write \"\" for an empty one")
	case looksLikeField.MatchString(first):
		return f, errorAt(i+1, "the first line is the password, but this looks like a field; quote it if it really is the password")
	}
	password, next, err := parseValue(lines, i)
	if err != nil {
		return f, err
	}
	f.password = password
	i = next

	seen := map[string]int{}
	for i < len(lines) {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			// The notes are everything after the first blank line, kept
			// exactly as written.
			f.notes = strings.Join(lines[i+1:], "\n")
			break
		}
		if strings.HasPrefix(line, "#") {
			i++
			continue
		}

		field, rest, err := parseKey(line, i+1)
		if err != nil {
			return f, err
		}
		// A reserved key is the same key in any case; a quoted one is a
		// custom field and only ever clashes with its exact self.
		id := "custom " + field.key
		if !field.quoted && isReserved(field.key) {
			id = strings.ToLower(field.key)
		}
		if prev, dup := seen[id]; dup {
			return f, errorAt(i+1, "%q is already set on line %d", field.key, prev)
		}
		seen[id] = i + 1

		lines[i] = rest
		value, next, err := parseValue(lines, i)
		if err != nil {
			return f, err
		}
		field.value = value
		f.fields = append(f.fields, field)
		i = next
	}
	return f, nil
}

// parseKey splits a field line into its key and what follows the colon.
func parseKey(line string, lineNo int) (formField, string, error) {
	field := formField{line: lineNo}
	rest := line

	if strings.HasPrefix(line, `"`) {
		quoted, err := strconv.QuotedPrefix(line)
		if err != nil {
			return field, "", errorAt(lineNo, "the quoted key is not closed or has a bad escape")
		}
		field.key, _ = strconv.Unquote(quoted)
		field.quoted = true
		rest = line[len(quoted):]
		if !strings.HasPrefix(rest, ":") {
			return field, "", errorAt(lineNo, "a quoted key has to be followed by \":\"")
		}
		return field, rest[1:], nil
	}

	key, after, ok := strings.Cut(rest, ":")
	if !ok {
		return field, "", errorAt(lineNo, "%q is not \"key: value\"", line)
	}
	field.key = strings.TrimSpace(key)
	if field.key == "" {
		return field, "", errorAt(lineNo, "the key is empty")
	}
	return field, after, nil
}

// parseValue reads the value that starts on lines[i] and returns the index of
// the line after it.
func parseValue(lines []string, i int) (string, int, error) {
	rest := strings.TrimLeft(lines[i], " \t")

	switch {
	case strings.HasPrefix(rest, "<<"):
		tag := strings.TrimRight(rest[2:], " \t")
		if tag == "" || strings.ContainsAny(tag, " \t") {
			return "", 0, errorAt(i+1, "a heredoc needs a terminator, as in <<END")
		}
		for j := i + 1; j < len(lines); j++ {
			if lines[j] == tag {
				return strings.Join(lines[i+1:j], "\n"), j + 1, nil
			}
		}
		return "", 0, errorAt(i+1, "<<%s is never closed: no line is just %q", tag, tag)

	case strings.HasPrefix(rest, `"`):
		quoted, err := strconv.QuotedPrefix(rest)
		if err != nil {
			return "", 0, errorAt(i+1, "the quoted value is not closed or has a bad escape")
		}
		if strings.TrimSpace(rest[len(quoted):]) != "" {
			return "", 0, errorAt(i+1, "something follows the closing quote")
		}
		value, _ := strconv.Unquote(quoted)
		return value, i + 1, nil

	default:
		return strings.TrimRight(rest, " \t"), i + 1, nil
	}
}
