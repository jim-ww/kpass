package kdbx

import (
	"strings"
	"testing"
)

// TestCompare exercises the check that everything else depends on: if it fails
// to notice dropped data, every other guarantee in this package is worthless.
func TestCompare(t *testing.T) {
	const original = `<KeePassFile>
		<Meta>
			<DatabaseName>Vault</DatabaseName>
			<CustomData>
				<Item><Key>KPXC_PLUGIN</Key><Value>on</Value></Item>
			</CustomData>
		</Meta>
		<Root>
			<Group>
				<Name>Work</Name>
				<Entry>
					<String><Key>Password</Key><Value Protected="True">abc</Value></String>
				</Entry>
			</Group>
		</Root>
	</KeePassFile>`

	tests := []struct {
		name      string
		reencoded string
		want      DiffKind
		wantPath  string
		lossy     bool
	}{{
		name:      "identical",
		reencoded: original,
	}, {
		name:      "dropped element",
		reencoded: strings.Replace(original, "<Item><Key>KPXC_PLUGIN</Key><Value>on</Value></Item>", "", 1),
		want:      DiffMissing,
		wantPath:  "KeePassFile/Meta/CustomData/Item",
		lossy:     true,
	}, {
		name:      "changed value",
		reencoded: strings.Replace(original, "<DatabaseName>Vault</DatabaseName>", "<DatabaseName>Other</DatabaseName>", 1),
		want:      DiffValue,
		wantPath:  "KeePassFile/Meta/DatabaseName",
		lossy:     true,
	}, {
		name:      "dropped protection",
		reencoded: strings.Replace(original, `Protected="True"`, "", 1),
		want:      DiffValue,
		wantPath:  "KeePassFile/Root/Group/Entry/String/Value/@",
		lossy:     true,
	}, {
		name:      "added element",
		reencoded: strings.Replace(original, "<Name>Work</Name>", "<Name>Work</Name><Notes></Notes>", 1),
		want:      DiffExtra,
		wantPath:  "KeePassFile/Root/Group/Notes",
	}, {
		name:      "dropped leaf",
		reencoded: strings.Replace(original, "<Name>Work</Name>", "", 1),
		want:      DiffMissing,
		wantPath:  "KeePassFile/Root/Group/Name",
		lossy:     true,
	}, {
		name:      "added empty element",
		reencoded: strings.Replace(original, "<DatabaseName>Vault</DatabaseName>", "<DatabaseName>Vault</DatabaseName><CustomIcons></CustomIcons>", 1),
		want:      DiffExtra,
		wantPath:  "KeePassFile/Meta/CustomIcons",
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := Fidelity{Differences: diff(t, original, tt.reencoded)}

			if tt.wantPath == "" {
				if !f.Clean() {
					t.Fatalf("expected no differences, got:\n%s", f.Summary(10))
				}
				return
			}
			if !hasDiff(f, tt.want, tt.wantPath) {
				t.Errorf("expected a %s at %s, got:\n%s", tt.want, tt.wantPath, f.Summary(10))
			}
			if f.Lossy() != tt.lossy {
				t.Errorf("Lossy() = %v, want %v (%s)", f.Lossy(), tt.lossy, f.Summary(10))
			}
		})
	}
}

// TestCompareIgnoresBooleanCase pins the one value difference that is not a
// difference: KeePass reads booleans case-insensitively and writes them
// inconsistently.
func TestCompareIgnoresBooleanCase(t *testing.T) {
	const a = `<Root><Group><EnableAutoType>false</EnableAutoType></Group></Root>`
	const b = `<Root><Group><EnableAutoType>False</EnableAutoType></Group></Root>`

	if d := diff(t, a, b); len(d) != 0 {
		t.Errorf("boolean capitalisation reported as a difference: %v", d)
	}
}

// TestCompareKeepsNonBooleanCase makes sure the case-insensitive comparison
// above does not leak into ordinary values such as passwords.
func TestCompareKeepsNonBooleanCase(t *testing.T) {
	const a = `<Root><Value>Secret</Value></Root>`
	const b = `<Root><Value>secret</Value></Root>`

	f := Fidelity{Differences: diff(t, a, b)}
	if !f.Lossy() {
		t.Error("a change of case in a value was not reported")
	}
}

func TestCompareIgnoresVolatileHeaderHash(t *testing.T) {
	const a = `<KeePassFile><Meta><HeaderHash>aaa</HeaderHash></Meta></KeePassFile>`
	const b = `<KeePassFile><Meta><HeaderHash>bbb</HeaderHash></Meta></KeePassFile>`

	if d := diff(t, a, b); len(d) != 0 {
		t.Errorf("HeaderHash reported as a difference: %v", d)
	}
}

func diff(t *testing.T, original, reencoded string) []Difference {
	t.Helper()

	a, err := parseXML([]byte(original))
	if err != nil {
		t.Fatalf("parsing original: %v", err)
	}
	b, err := parseXML([]byte(reencoded))
	if err != nil {
		t.Fatalf("parsing re-encoding: %v", err)
	}
	return compare(a, b)
}

func hasDiff(f Fidelity, kind DiffKind, path string) bool {
	for _, d := range f.Differences {
		if d.Kind == kind && d.Path == path {
			return true
		}
	}
	return false
}
