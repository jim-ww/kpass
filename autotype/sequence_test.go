package autotype

import (
	"strings"
	"testing"
	"time"
)

func testValues() Values {
	return Values{
		Username: "alice",
		Password: "s3cret",
		URL:      "https://example.com",
		Title:    "Example",
		Notes:    "some notes",
		TOTP:     "123456",
		Fields: func(name string) (string, bool) {
			if name == "PIN" {
				return "4321", true
			}
			return "", false
		},
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name     string
		sequence string
		want     []Step
	}{{
		name:     "the default",
		sequence: DefaultSequence,
		want: []Step{
			{Text: "alice"}, {Key: "Tab"}, {Text: "s3cret"}, {Key: "Return"},
		},
	}, {
		name:     "literal text around placeholders",
		sequence: "user={USERNAME} pass={PASSWORD}",
		want:     []Step{{Text: "user=alice pass=s3cret"}},
	}, {
		name:     "a custom field",
		sequence: "{S:PIN}",
		want:     []Step{{Text: "4321"}},
	}, {
		name:     "a one-time password",
		sequence: "{TOTP}",
		want:     []Step{{Text: "123456"}},
	}, {
		name:     "a delay",
		sequence: "{USERNAME}{DELAY 500}{PASSWORD}",
		want: []Step{
			{Text: "alice"}, {Delay: 500 * time.Millisecond}, {Text: "s3cret"},
		},
	}, {
		name:     "braces themselves",
		sequence: "{{}{USERNAME}{}}",
		want:     []Step{{Text: "{alice}"}},
	}, {
		name:     "placeholders are not case sensitive",
		sequence: "{username}{tab}",
		want:     []Step{{Text: "alice"}, {Key: "Tab"}},
	}, {
		name:     "every key",
		sequence: "{ESC}{HOME}{DOWN}",
		want:     []Step{{Key: "Escape"}, {Key: "Home"}, {Key: "Down"}},
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.sequence, testValues())
			if err != nil {
				t.Fatalf("Parse() = %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("Parse() = %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("step %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestParseRejectsNonsense(t *testing.T) {
	tests := []string{
		"{USERNAME",
		"{NOSUCHTHING}",
		"{DELAY soon}",
		"{DELAY -1}",
		"{S:Missing}",
	}

	for _, sequence := range tests {
		t.Run(sequence, func(t *testing.T) {
			if _, err := Parse(sequence, testValues()); err == nil {
				t.Error("Parse() accepted an unusable sequence")
			}
		})
	}
}

func TestParseWithoutAOneTimePassword(t *testing.T) {
	values := testValues()
	values.TOTP = ""

	if _, err := Parse("{TOTP}", values); err == nil {
		t.Error("Parse() accepted {TOTP} on an entry that has none")
	}
}

// TestDescribeHidesSecrets is what makes a dry run safe to look at.
func TestDescribeHidesSecrets(t *testing.T) {
	steps, err := Parse(DefaultSequence, testValues())
	if err != nil {
		t.Fatal(err)
	}

	got := Describe(steps, []string{"s3cret"})
	if strings.Contains(got, "s3cret") {
		t.Errorf("Describe() printed the password: %q", got)
	}
	if !strings.Contains(got, "alice") || !strings.Contains(got, "[Tab]") {
		t.Errorf("Describe() = %q, want the sequence", got)
	}
}

func TestFindReportsWhatIsMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", ":0")

	_, err := Find()
	if err == nil {
		t.Fatal("Find() found a tool that is not installed")
	}
	if !strings.Contains(err.Error(), "xdotool") {
		t.Errorf("error = %v, want it to name what to install", err)
	}
}

// TestFindPrefersTheSessionsTool checks that a Wayland session is not handed an
// X11 tool, which would type into the wrong place.
func TestFindPrefersTheSessionsTool(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"xdotool", "wtype"} {
		if err := writeExecutable(dir, name); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)

	t.Setenv("WAYLAND_DISPLAY", "wayland-0")
	t.Setenv("DISPLAY", ":0")
	typer, err := Find()
	if err != nil {
		t.Fatal(err)
	}
	if typer.Name() != "wtype" {
		t.Errorf("on Wayland Find() chose %s, want wtype", typer.Name())
	}

	t.Setenv("WAYLAND_DISPLAY", "")
	typer, err = Find()
	if err != nil {
		t.Fatal(err)
	}
	if typer.Name() != "xdotool" {
		t.Errorf("on X11 Find() chose %s, want xdotool", typer.Name())
	}
}
