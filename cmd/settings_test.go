package cmd

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func TestSettingsPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{"generate": {"length": 30, "Words": 4}, "agent": {"timeout": 90}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.Int("length", 20, "")
	flags.Int("special", 7, "")

	s := newSettings()
	s.SetDefault("agent.timeout", time.Minute)
	s.SetDefault("clipboard.timeout", 15*time.Second)
	if err := s.load(path); err != nil {
		t.Fatal(err)
	}
	bindPrefixed(s, flags, prefixGenerate)

	if got := s.GetInt("generate.length"); got != 30 {
		t.Errorf("file over flag default: got %d", got)
	}
	if got := s.GetInt("generate.special"); got != 7 {
		t.Errorf("flag default: got %d", got)
	}
	if got := s.GetInt("generate.words"); got != 4 {
		t.Errorf("keys are case-insensitive: got %d", got)
	}
	if got := s.GetDuration("agent.timeout"); got != 90*time.Second {
		t.Errorf("a bare number is seconds: got %v", got)
	}
	if got := s.GetDuration("clipboard.timeout"); got != 15*time.Second {
		t.Errorf("default: got %v", got)
	}

	t.Setenv("KPGO_GENERATE_LENGTH", "40")
	if got := s.GetInt("generate.length"); got != 40 {
		t.Errorf("environment over file: got %d", got)
	}

	if err := flags.Parse([]string{"--length", "50"}); err != nil {
		t.Fatal(err)
	}
	if got := s.GetInt("generate.length"); got != 50 {
		t.Errorf("flag over environment: got %d", got)
	}

	s.Set("generate.length", 60)
	if got := s.GetInt("generate.length"); got != 60 {
		t.Errorf("override over flag: got %d", got)
	}
}

func TestSettingsMissingFile(t *testing.T) {
	s := newSettings()
	if err := s.load(filepath.Join(t.TempDir(), "absent.json")); err != nil {
		t.Fatalf("a missing file is not an error: %v", err)
	}
	if s.fileUsed() != "" {
		t.Errorf("fileUsed = %q for a missing file", s.fileUsed())
	}
}

func TestSettingsRejectsBadFiles(t *testing.T) {
	for name, content := range map[string]string{
		"syntax": `{"database": `,
		"list":   `{"generate": {"length": [1, 2]}}`,
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := newSettings().load(path); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
