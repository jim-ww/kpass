package audit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jim/kpgo/kdbx"
)

// newDatabase builds a database with the given entries, as "group/title" to
// password.
func newDatabase(t *testing.T, entries map[string]string) *kdbx.DB {
	t.Helper()

	path := filepath.Join(t.TempDir(), "audit.kdbx")
	db, err := kdbx.Create(path, kdbx.Credentials{Password: []byte("pw")}, kdbx.CreateOptions{
		Iterations: 1, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	for path, password := range entries {
		i := strings.LastIndex(path, "/")
		groupPath, title := "", path
		if i >= 0 {
			groupPath, title = path[:i], path[i+1:]
		}
		group, err := db.EnsureGroup(groupPath)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := group.AddEntry(title)
		if err != nil {
			t.Fatal(err)
		}
		entry.SetField(kdbx.FieldPassword, password)
	}
	return db
}

func findings(report Report, kind Kind) []string {
	var out []string
	for _, f := range report.Findings {
		if f.Kind == kind {
			out = append(out, f.Path)
		}
	}
	return out
}

func TestRun(t *testing.T) {
	db := newDatabase(t, map[string]string{
		"Weak":     "password",
		"Short":    "abc",
		"Strong":   "kQ3$mZ9!vB7@xN2#pL5&wR8^",
		"ReusedA":  "shared-but-quite-long-and-random-xK92",
		"ReusedB":  "shared-but-quite-long-and-random-xK92",
		"NoSecret": "",
	})

	report, err := Run(db, Options{})
	if err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if report.Checked != 6 {
		t.Errorf("checked %d entries, want 6", report.Checked)
	}

	tests := []struct {
		kind Kind
		want []string
	}{
		{Weak, []string{"Short", "Weak"}},
		{Short, []string{"Short"}},
		{Reused, []string{"ReusedA", "ReusedB"}},
		{Empty, []string{"NoSecret"}},
	}
	for _, tt := range tests {
		t.Run(string(tt.kind), func(t *testing.T) {
			got := findings(report, tt.kind)
			if len(got) != len(tt.want) {
				t.Fatalf("%s = %v, want %v", tt.kind, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("%s = %v, want %v", tt.kind, got, tt.want)
				}
			}
		})
	}

	// A strong, unique password must not be reported at all.
	for _, f := range report.Findings {
		if f.Path == "Strong" {
			t.Errorf("a strong unique password was reported: %+v", f)
		}
	}
}

func TestRunThresholds(t *testing.T) {
	db := newDatabase(t, map[string]string{"Entry": "kQ3$mZ9!"})

	lenient, err := Run(db, Options{MinEntropy: 10, MinLength: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(lenient.Findings) != 0 {
		t.Errorf("lenient thresholds still reported %v", lenient.Findings)
	}

	strict, err := Run(db, Options{MinEntropy: 200, MinLength: 40})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings(strict, Weak)) != 1 || len(findings(strict, Short)) != 1 {
		t.Errorf("strict thresholds reported %v", strict.Findings)
	}
}

func TestRunSkipsRecycleBin(t *testing.T) {
	db := newDatabase(t, map[string]string{"Doomed": "password"})

	entry, err := db.Entry("Doomed")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(entry); err != nil {
		t.Fatal(err)
	}

	report, err := Run(db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Checked != 0 {
		t.Errorf("checked %d entries, want none: the recycle bin is not worth auditing", report.Checked)
	}

	included, err := Run(db, Options{IncludeRecycleBin: true})
	if err != nil {
		t.Fatal(err)
	}
	if included.Checked != 1 {
		t.Errorf("checked %d entries with the recycle bin included, want 1", included.Checked)
	}
}

func TestRunMaxAge(t *testing.T) {
	db := newDatabase(t, map[string]string{"Entry": "kQ3$mZ9!vB7@xN2#pL5&wR8^"})

	report, err := Run(db, Options{MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings(report, Old)) != 0 {
		t.Errorf("a password created just now was called old: %v", report.Findings)
	}

	report, err = Run(db, Options{MaxAge: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings(report, Old)) != 1 {
		t.Errorf("Old = %v, want the entry", findings(report, Old))
	}
}

func TestFileChecker(t *testing.T) {
	// The published list is "HASH:COUNT" per line, upper case.
	path := filepath.Join(t.TempDir(), "hibp.txt")
	content := strings.Join([]string{
		hashOf("password") + ":9659365",
		hashOf("letmein") + ":172576",
		"0000000000000000000000000000000000000000:1",
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := FileChecker{Path: path}.Check([]string{"password", "not-in-the-list"})
	if err != nil {
		t.Fatalf("Check() = %v", err)
	}
	if len(got) != 1 || got["password"] != 9659365 {
		t.Errorf("Check() = %v, want password seen 9659365 times", got)
	}

	if _, err := (FileChecker{Path: filepath.Join(t.TempDir(), "missing")}).Check(nil); err == nil {
		t.Error("Check() accepted a list that does not exist")
	}
}

func TestRunWithBreachChecker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hibp.txt")
	if err := os.WriteFile(path, []byte(hashOf("kQ3$mZ9!vB7@xN2#pL5&wR8^")+":42\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	db := newDatabase(t, map[string]string{"Entry": "kQ3$mZ9!vB7@xN2#pL5&wR8^"})
	report, err := Run(db, Options{Breaches: FileChecker{Path: path}})
	if err != nil {
		t.Fatal(err)
	}

	got := findings(report, Breached)
	if len(got) != 1 || got[0] != "Entry" {
		t.Fatalf("Breached = %v, want the entry", got)
	}
	for _, f := range report.Findings {
		if f.Kind == Breached && !strings.Contains(f.Detail, "42") {
			t.Errorf("the finding does not say how often it was seen: %q", f.Detail)
		}
	}
}

// TestAPIChecker drives the range API against a local stand-in, and checks the
// property that makes the lookup acceptable at all: only a hash prefix is sent.
func TestAPIChecker(t *testing.T) {
	const password = "password"
	hash := hashOf(password)

	var requested []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := strings.TrimPrefix(r.URL.Path, "/range/")
		requested = append(requested, prefix)

		// A padded response, the way the real service answers.
		fmt.Fprintf(w, "%s:9659365\r\n", hash[5:])
		fmt.Fprintf(w, "%s:0\r\n", strings.Repeat("A", 35))
	}))
	defer server.Close()

	checker := APIChecker{Client: server.Client(), Context: t.Context()}
	checker.endpoint = server.URL + "/range/"

	got, err := checker.Check([]string{password})
	if err != nil {
		t.Fatalf("Check() = %v", err)
	}
	if got[password] != 9659365 {
		t.Errorf("Check() = %v, want the password seen 9659365 times", got)
	}

	if len(requested) != 1 || requested[0] != hash[:5] {
		t.Fatalf("requested %v, want just the five character prefix %q", requested, hash[:5])
	}
	for _, path := range requested {
		if strings.Contains(path, password) || len(path) != 5 {
			t.Errorf("the request path %q reveals more than a prefix", path)
		}
	}
}

func TestAPICheckerReportsServiceFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer server.Close()

	checker := APIChecker{Client: server.Client(), Context: t.Context()}
	checker.endpoint = server.URL + "/range/"

	if _, err := checker.Check([]string{"password"}); err == nil {
		t.Error("Check() ignored a failing service")
	}
}
