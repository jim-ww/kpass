package cli

import (
	"reflect"
	"strings"
	"testing"
)

func TestFormRoundTrip(t *testing.T) {
	tests := map[string]form{
		"plain": {
			password: "s3cret",
			fields:   []formField{{key: "username", value: "alice"}, {key: "url", value: "https://example.com"}},
			notes:    "some notes\nover two lines",
		},
		"empty password and values": {
			fields: []formField{{key: "username"}, {key: "url"}},
		},
		"surrounding spaces": {
			password: " leading and trailing ",
			fields:   []formField{{key: "pin", value: "  1234 "}},
		},
		"multiline": {
			password: "line one\nline two",
			fields: []formField{
				{key: "SSH key", value: "-----BEGIN KEY-----\nabc\n-----END KEY-----"},
				{key: "trailing newline", value: "a\nb\n"},
			},
		},
		"terminator inside the value": {
			fields: []formField{{key: "k", value: "a\nEND\nEND2\nb"}},
		},
		"multiline with trailing spaces": {
			fields: []formField{{key: "k", value: "a  \nb"}},
		},
		"control characters": {
			password: "tab\there",
			fields:   []formField{{key: "k", value: "bell\a"}},
		},
		"values that look like syntax": {
			password: "# not a comment",
			fields: []formField{
				{key: "a", value: `"quoted"`},
				{key: "b", value: "<<END"},
				{key: "c", value: "# hash"},
			},
		},
		"password that looks like a field": {
			password: "username: bob",
		},
		"awkward keys": {
			fields: []formField{
				{key: "has: colon", value: "1"},
				{key: " spaced ", value: "2"},
				{key: "#hash", value: "3"},
				{key: `"quote`, value: "4"},
				{key: "URL", quoted: true, value: "a custom field named URL"},
				{key: "multi\nline", value: "5"},
			},
		},
		"notes with blank lines and trailing newline": {
			password: "p",
			notes:    "\nfirst line blank\n\n# not a comment\nusername: not a field\n",
		},
	}

	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			text := want.String()
			got, err := parseForm(text)
			if err != nil {
				t.Fatalf("parseForm() = %v\n%s", err, text)
			}
			if !sameForm(got, want) {
				t.Errorf("round trip changed the form\ntext:\n%s\ngot:  %#v\nwant: %#v", text, got, want)
			}
		})
	}
}

// sameForm compares forms the way an entry would see them. A key's quoting is
// part of its meaning only when it reads like a reserved key.
func sameForm(a, b form) bool {
	if a.password != b.password || a.notes != b.notes || len(a.fields) != len(b.fields) {
		return false
	}
	for i := range a.fields {
		x, y := a.fields[i], b.fields[i]
		if x.key != y.key || x.value != y.value {
			return false
		}
		if isReserved(x.key) && x.quoted != y.quoted {
			return false
		}
	}
	return true
}

func TestFormSurvivesEditorHabits(t *testing.T) {
	want := form{
		password: "p",
		fields:   []formField{{key: "username", value: "alice"}, {key: "k", value: "a\nb"}},
		notes:    "notes",
	}
	text := want.String()

	// Trailing spaces added, CRLF line endings, and no newline at the end.
	mangled := strings.ReplaceAll(text, "alice\n", "alice   \n")
	mangled = strings.ReplaceAll(mangled, "\n", "\r\n")
	mangled = strings.TrimSuffix(mangled, "\r\n")

	got, err := parseForm(mangled)
	if err != nil {
		t.Fatalf("parseForm() = %v", err)
	}
	if got.password != "p" || got.fields[0].value != "alice" || got.fields[1].value != "a\nb" {
		t.Errorf("got %#v", got)
	}
}

func TestFormComments(t *testing.T) {
	got, err := parseForm("# header\n# more\np\n# a field commented out: x\nusername: a\n\n# kept in notes\n")
	if err != nil {
		t.Fatal(err)
	}
	want := form{password: "p", fields: []formField{{key: "username", value: "a"}}, notes: "# kept in notes"}
	if !sameForm(got, want) {
		t.Errorf("got %#v", got)
	}
}

func TestFormErrors(t *testing.T) {
	tests := map[string]struct {
		text string
		line int
	}{
		"nothing":                  {"# only a comment\n", 2},
		"missing password":         {"\nusername: a\n", 1},
		"field as password":        {"username: a\nurl: b\n", 1},
		"not key value":            {"p\nusername alice\n", 2},
		"empty key":                {"p\n: value\n", 2},
		"duplicate":                {"p\nk: 1\nk: 2\n", 3},
		"duplicate reserved case":  {"p\nusername: a\nUserName: b\n", 3},
		"open heredoc":             {"p\nk: <<END\nline\n", 2},
		"heredoc without tag":      {"p\nk: <<\n", 2},
		"open quote":               {"p\nk: \"abc\n", 2},
		"bad escape":               {"p\nk: \"\\q\"\n", 2},
		"text after quote":         {"p\nk: \"a\" b\n", 2},
		"quoted key without colon": {"p\n\"k\" v\n", 2},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseForm(tt.text)
			fe, ok := err.(*formError)
			if !ok {
				t.Fatalf("parseForm() = %v, want a form error", err)
			}
			if fe.line != tt.line {
				t.Errorf("error on line %d, want %d: %v", fe.line, tt.line, err)
			}
		})
	}
}

func FuzzFormRoundTrip(f *testing.F) {
	f.Add("s3cret", "key", "value", "notes")
	f.Add("", "", "", "")
	f.Add("a\nb", "k:\"", "<<END\nEND", "\n\n")
	f.Add(" x ", "#", "\t", "\r\n")

	f.Fuzz(func(t *testing.T, password, key, value, notes string) {
		want := form{password: password, notes: notes}
		if key != "" {
			want.fields = []formField{{key: key, value: value, quoted: isReserved(key)}}
		}
		got, err := parseForm(want.String())
		if err != nil {
			t.Fatalf("parseForm() = %v\n%q", err, want.String())
		}
		// Notes are kept verbatim except for the line endings and trailing
		// blank lines an editor may change; the round trip itself must be
		// exact.
		if !sameForm(got, want) && !reflect.DeepEqual(got, want) {
			t.Errorf("round trip changed the form\ntext: %q\ngot:  %#v\nwant: %#v", want.String(), got, want)
		}
	})
}
