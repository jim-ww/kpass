package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runNoDB drives the command tree for commands that do not open a database.
func runNoDB(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	isolate(t)

	var out, errOut bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(""))
	root.SetArgs(args)

	err := root.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

func TestGenerate(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		check   func(t *testing.T, password string)
		wantErr bool
	}{{
		name: "default length",
		args: []string{"generate"},
		check: func(t *testing.T, p string) {
			if len(p) != 24 {
				t.Errorf("length = %d, want 24", len(p))
			}
		},
	}, {
		name: "explicit length",
		args: []string{"generate", "-L", "40"},
		check: func(t *testing.T, p string) {
			if len(p) != 40 {
				t.Errorf("length = %d, want 40", len(p))
			}
		},
	}, {
		name: "digits only",
		args: []string{"generate", "-n", "-L", "30"},
		check: func(t *testing.T, p string) {
			if strings.Trim(p, "0123456789") != "" {
				t.Errorf("password %q is not all digits", p)
			}
		},
	}, {
		name: "custom set",
		args: []string{"generate", "-c", "ab", "-L", "30"},
		check: func(t *testing.T, p string) {
			if strings.Trim(p, "ab") != "" {
				t.Errorf("password %q uses characters outside the custom set", p)
			}
		},
	}, {
		name: "exclude",
		args: []string{"generate", "-n", "-x", "0123456", "-L", "30"},
		check: func(t *testing.T, p string) {
			if strings.ContainsAny(p, "0123456") {
				t.Errorf("password %q contains an excluded character", p)
			}
		},
	}, {
		name:    "impossible length",
		args:    []string{"generate", "-L", "0"},
		wantErr: true,
	}, {
		name:    "custom conflicts with a set",
		args:    []string{"generate", "-c", "ab", "-n"},
		wantErr: true,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := runNoDB(t, tt.args...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.check != nil {
				tt.check(t, strings.TrimSpace(out))
			}
		})
	}
}

func TestGenerateCount(t *testing.T) {
	out, _, err := runNoDB(t, "generate", "-N", "5")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Fields(out)); got != 5 {
		t.Errorf("generated %d passwords, want 5", got)
	}
}

// TestGenerateEntropyGoesToStderr keeps the command usable in a pipeline: only
// the password itself may reach standard output.
func TestGenerateEntropyGoesToStderr(t *testing.T) {
	out, errOut, err := runNoDB(t, "generate", "-E")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "entropy") {
		t.Errorf("entropy reported on stdout: %q", out)
	}
	if !strings.Contains(errOut, "bits of entropy") {
		t.Errorf("entropy not reported on stderr: %q", errOut)
	}
}

func TestDiceware(t *testing.T) {
	out, _, err := runNoDB(t, "diceware", "-W", "5")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Fields(out)); got != 5 {
		t.Errorf("passphrase %q does not have 5 words", out)
	}
}

func TestDicewareSeparator(t *testing.T) {
	out, _, err := runNoDB(t, "diceware", "-W", "4", "--separator", "-")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(strings.TrimSpace(out), "-"); got != 3 {
		t.Errorf("passphrase %q has %d separators, want 3", strings.TrimSpace(out), got)
	}
}

func TestDicewareCustomWordlist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(path, []byte("# a comment\nalpha\nbravo\ncharlie\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runNoDB(t, "diceware", "-W", "10", "-w", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range strings.Fields(out) {
		if word != "alpha" && word != "bravo" && word != "charlie" {
			t.Errorf("word %q is not from the given wordlist", word)
		}
	}
}

func TestDicewareRejectsUnusableWordlist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(path, []byte("lonely\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runNoDB(t, "diceware", "-w", path); err == nil {
		t.Error("a one-word wordlist was accepted")
	}
	if _, _, err := runNoDB(t, "diceware", "-w", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing wordlist was accepted")
	}
}

func TestEstimate(t *testing.T) {
	tests := []struct {
		password string
		want     string
	}{
		{"aaaaaaaa", "poor"},
		{"kQ3$mZ9!vB7@xN2#pL5&", "excellent"},
	}

	for _, tt := range tests {
		t.Run(tt.password, func(t *testing.T) {
			out, _, err := runNoDB(t, "estimate", tt.password)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("estimate = %q, want it to say %q", out, tt.want)
			}
			if !strings.Contains(out, "Entropy") {
				t.Errorf("estimate = %q, want an entropy figure", out)
			}
		})
	}
}

func TestEstimateReadsFromStdin(t *testing.T) {
	isolate(t)

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader("aaaaaaaa\n"))
	root.SetArgs([]string{"estimate"})

	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Length 8") {
		t.Errorf("estimate = %q, want the password read from stdin", out.String())
	}
}

// TestGeneratorDefaultsFromConfig checks that the generators can be tuned
// without passing flags every time.
func TestGeneratorDefaultsFromConfig(t *testing.T) {
	isolate(t)

	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	if err := os.WriteFile(config, []byte(`{"generate": {"length": 33}, "diceware": {"words": 3}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--config", config, "generate"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(strings.TrimSpace(out.String())); got != 33 {
		t.Errorf("configured length not used: got %d characters", got)
	}

	out.Reset()
	root = NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--config", config, "diceware"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Fields(out.String())); got != 3 {
		t.Errorf("configured word count not used: got %d words", got)
	}
}
