package cmd

import (
	"strings"
	"testing"
)

func TestTypeDryRun(t *testing.T) {
	out, _, err := runInput(t, fixture, "", "type", "Work/Example", "--dry-run")
	if err != nil {
		t.Fatalf("type --dry-run = %v", err)
	}
	if !strings.Contains(out, "alice2") || !strings.Contains(out, "[Tab]") {
		t.Errorf("dry run does not show the sequence:\n%s", out)
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("dry run printed the password:\n%s", out)
	}
}

func TestTypeUsesTheEntrySequence(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--field", "AutoTypeSequence={TITLE}"); err != nil {
		t.Fatal(err)
	}

	out, _, err := runInput(t, db, "", "type", "Work/Example", "--dry-run")
	if err != nil {
		t.Fatalf("type = %v", err)
	}
	if strings.TrimSpace(out) != "Example" {
		t.Errorf("the entry's own sequence was not used: %q", out)
	}

	// An explicit sequence wins over the entry's.
	out, _, err = runInput(t, db, "", "type", "Work/Example", "--sequence", "{USERNAME}", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "alice2" {
		t.Errorf("--sequence did not win: %q", out)
	}
}

func TestTypeRejectsABadSequence(t *testing.T) {
	if _, _, err := runInput(t, fixture, "", "type", "Work/Example", "--sequence", "{NOPE}", "--dry-run"); err == nil {
		t.Error("type accepted a sequence with an unknown placeholder")
	}
}
