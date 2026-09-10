// Package autotype types an entry's credentials into whatever window has focus,
// the way KeePassXC's auto-type does.
//
// It drives whichever typing tool the session provides rather than linking one,
// so it cross-compiles like the rest of this program and works on X11, Wayland
// and macOS as long as the corresponding tool is installed.
package autotype

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultSequence is what KeePassXC types when an entry says nothing else.
const DefaultSequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}"

// SequenceField is the entry field KeePassXC keeps a per-entry sequence in.
const SequenceField = "AutoTypeSequence"

// Step is one thing to do: type some text, press a key, or wait.
type Step struct {
	Text  string
	Key   string
	Delay time.Duration
}

// Values are what the placeholders in a sequence stand for.
type Values struct {
	Username string
	Password string
	URL      string
	Title    string
	Notes    string
	TOTP     string
	// Fields covers {S:Name}, which stands for a custom field.
	Fields func(name string) (string, bool)
}

// keyNames maps the placeholders that mean a key press onto the names the
// typing tools use.
var keyNames = map[string]string{
	"TAB":       "Tab",
	"ENTER":     "Return",
	"SPACE":     "space",
	"ESC":       "Escape",
	"BACKSPACE": "BackSpace",
	"BKSP":      "BackSpace",
	"DELETE":    "Delete",
	"DEL":       "Delete",
	"INSERT":    "Insert",
	"INS":       "Insert",
	"HOME":      "Home",
	"END":       "End",
	"PGUP":      "Prior",
	"PGDN":      "Next",
	"UP":        "Up",
	"DOWN":      "Down",
	"LEFT":      "Left",
	"RIGHT":     "Right",
}

// Parse turns a sequence into the steps that carry it out.
//
// The syntax is KeePassXC's: {USERNAME}, {PASSWORD}, {TOTP}, {TAB}, {ENTER},
// {DELAY 500} and {S:Field} for a custom field. Anything outside braces is
// typed as it is, and {{} and {}} are the braces themselves.
func Parse(sequence string, values Values) ([]Step, error) {
	var steps []Step
	var text strings.Builder

	flush := func() {
		if text.Len() > 0 {
			steps = append(steps, Step{Text: text.String()})
			text.Reset()
		}
	}

	for i := 0; i < len(sequence); {
		if sequence[i] != '{' {
			text.WriteByte(sequence[i])
			i++
			continue
		}

		// The braces themselves are written {{} and {}}, which have to be
		// recognised before the placeholder is read: the closing brace of
		// {}} is not the one that ends it.
		if rest := sequence[i:]; strings.HasPrefix(rest, "{{}") {
			text.WriteByte('{')
			i += 3
			continue
		} else if strings.HasPrefix(rest, "{}}") {
			text.WriteByte('}')
			i += 3
			continue
		}

		end := strings.IndexByte(sequence[i:], '}')
		if end < 0 {
			return nil, fmt.Errorf("unclosed placeholder in %q", sequence)
		}
		placeholder := sequence[i+1 : i+end]
		i += end + 1

		name := strings.ToUpper(strings.TrimSpace(placeholder))

		if key, ok := keyNames[name]; ok {
			flush()
			steps = append(steps, Step{Key: key})
			continue
		}
		if after, ok := strings.CutPrefix(name, "DELAY "); ok {
			milliseconds, err := strconv.Atoi(strings.TrimSpace(after))
			if err != nil || milliseconds < 0 {
				return nil, fmt.Errorf("%q is not a delay in milliseconds", placeholder)
			}
			flush()
			steps = append(steps, Step{Delay: time.Duration(milliseconds) * time.Millisecond})
			continue
		}
		if field, ok := cutPrefixFold(placeholder, "S:"); ok {
			value, found := lookupField(values, field)
			if !found {
				return nil, fmt.Errorf("the entry has no field %q", field)
			}
			text.WriteString(value)
			continue
		}

		value, err := standardValue(name, values)
		if err != nil {
			return nil, err
		}
		text.WriteString(value)
	}

	flush()
	return steps, nil
}

func standardValue(name string, values Values) (string, error) {
	switch name {
	case "USERNAME":
		return values.Username, nil
	case "PASSWORD":
		return values.Password, nil
	case "URL":
		return values.URL, nil
	case "TITLE":
		return values.Title, nil
	case "NOTES":
		return values.Notes, nil
	case "TOTP":
		if values.TOTP == "" {
			return "", fmt.Errorf("the entry has no one-time password")
		}
		return values.TOTP, nil
	default:
		return "", fmt.Errorf("unknown placeholder {%s}", name)
	}
}

func lookupField(values Values, name string) (string, bool) {
	if values.Fields == nil {
		return "", false
	}
	return values.Fields(name)
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

// Describe renders the steps for a dry run, with the secrets left out: the
// point of showing what would be typed is to check the sequence, not to print
// the password to the terminal.
func Describe(steps []Step, secrets []string) string {
	var b strings.Builder
	for i, step := range steps {
		if i > 0 {
			b.WriteString(" ")
		}
		switch {
		case step.Key != "":
			fmt.Fprintf(&b, "[%s]", step.Key)
		case step.Delay > 0:
			fmt.Fprintf(&b, "[wait %s]", step.Delay)
		default:
			b.WriteString(redact(step.Text, secrets))
		}
	}
	return b.String()
}

func redact(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "********")
		}
	}
	return text
}
