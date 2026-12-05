package clipboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeTool installs a script that records what it was given, and points the
// clipboard at it. It returns the file the script writes to.
func fakeTool(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tool is a shell script")
	}

	dir := t.TempDir()
	record := filepath.Join(dir, "record")
	path := filepath.Join(dir, "fake-copy")

	content := "#!/bin/sh\n" + strings.ReplaceAll(script, "{{record}}", record) + "\n"
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")

	previous := tools
	tools = []tool{{
		name:  "fake-copy",
		copy:  []string{"fake-copy"},
		clear: []string{"fake-copy", "--clear"},
	}}
	t.Cleanup(func() { tools = previous })

	return record
}

func TestCopy(t *testing.T) {
	record := fakeTool(t, `cat > {{record}}`)

	if err := Copy(t.Context(), "s3cret"); err != nil {
		t.Fatalf("Copy() = %v", err)
	}

	content, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("the tool was not run: %v", err)
	}
	if string(content) != "s3cret" {
		t.Errorf("the tool received %q, want %q", content, "s3cret")
	}
}

func TestClear(t *testing.T) {
	record := fakeTool(t, `echo "$@" > {{record}}`)

	if err := Clear(t.Context()); err != nil {
		t.Fatalf("Clear() = %v", err)
	}

	content, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("the tool was not run: %v", err)
	}
	if !strings.Contains(string(content), "--clear") {
		t.Errorf("the tool was run as %q, want it to clear", content)
	}
}

// TestClearFallsBackToCopyingNothing covers the tools that have no clear
// command of their own.
func TestClearFallsBackToCopyingNothing(t *testing.T) {
	record := fakeTool(t, `cat > {{record}}`)
	tools[0].clear = nil

	if err := Clear(t.Context()); err != nil {
		t.Fatalf("Clear() = %v", err)
	}
	content, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	if len(content) != 0 {
		t.Errorf("the tool received %q, want nothing", content)
	}
}

func TestFailingToolIsReported(t *testing.T) {
	fakeTool(t, `echo "no clipboard here" >&2; exit 1`)

	err := Copy(t.Context(), "s3cret")
	if err == nil {
		t.Fatal("Copy() ignored a failing tool")
	}
	if !strings.Contains(err.Error(), "no clipboard here") {
		t.Errorf("error = %v, want it to include what the tool said", err)
	}
}

func TestNoToolAvailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")

	previous := tools
	tools = []tool{{name: "definitely-not-installed", copy: []string{"definitely-not-installed"}}}
	t.Cleanup(func() { tools = previous })

	if _, ok := Available(); ok {
		t.Error("Available() reported a tool that is not installed")
	}
	err := Copy(t.Context(), "x")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Copy() = %v, want ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "definitely-not-installed") {
		t.Errorf("error = %v, want it to name what could be installed", err)
	}
}

func TestAvailable(t *testing.T) {
	fakeTool(t, `exit 0`)

	name, ok := Available()
	if !ok || name != "fake-copy" {
		t.Errorf("Available() = %q, %v, want the fake tool", name, ok)
	}
}

// TestSessionDecidesWhichToolIsUsed checks that an X11 tool is not chosen on a
// machine with no display at all.
func TestSessionDecidesWhichToolIsUsed(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")

	previous := tools
	tools = []tool{{name: "x-only", copy: []string{"sh"}, x11: true}}
	t.Cleanup(func() { tools = previous })

	if _, ok := Available(); ok {
		t.Error("an X11 tool was chosen with no display")
	}

	t.Setenv("DISPLAY", ":0")
	if _, ok := Available(); !ok {
		t.Error("an X11 tool was not chosen with a display")
	}
}

func TestContextCancels(t *testing.T) {
	fakeTool(t, `sleep 30`)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := Copy(ctx, "x"); err == nil {
		t.Error("Copy() ignored a cancelled context")
	}
}

// TestCopySensitive checks that a copy is marked as a secret, and still works
// with a tool too old to know how.
func TestCopySensitive(t *testing.T) {
	record := fakeTool(t, `echo "$@" > {{record}}.args; cat > {{record}}`)
	tools[0].sensitive = []string{"--sensitive"}
	if err := Copy(t.Context(), "s3cret"); err != nil {
		t.Fatalf("Copy() = %v", err)
	}
	if args, _ := os.ReadFile(record + ".args"); !strings.Contains(string(args), "--sensitive") {
		t.Errorf("the tool was run as %q, want it marked sensitive", args)
	}

	record = fakeTool(t, `[ "$1" = --sensitive ] && exit 2; cat > {{record}}`)
	tools[0].sensitive = []string{"--sensitive"}
	if err := Copy(t.Context(), "s3cret"); err != nil {
		t.Fatalf("Copy() with an old tool = %v", err)
	}
	if content, _ := os.ReadFile(record); string(content) != "s3cret" {
		t.Errorf("the old tool received %q", content)
	}
}
