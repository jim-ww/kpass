package autotype

import "testing"

// A sequence can come from an entry in the database, so parsing one must never
// panic however it is written.
func FuzzParse(f *testing.F) {
	f.Add(DefaultSequence)
	f.Add("{USERNAME}{TAB}{PASSWORD}")
	f.Add("{S:Field}{DELAY 100}")
	f.Add("{{}{}}")
	f.Add("")

	values := Values{
		Username: "u", Password: "p", URL: "url", Title: "t", Notes: "n", TOTP: "123456",
		Fields: func(name string) (string, bool) { return "custom", name != "" },
	}

	f.Fuzz(func(t *testing.T, sequence string) {
		steps, err := Parse(sequence, values)
		if err != nil {
			return
		}
		// Describing what would be typed must not panic either, and must not
		// leak the password.
		if out := Describe(steps, []string{values.Password}); out == values.Password {
			t.Errorf("Describe() printed the password for %q", sequence)
		}
	})
}
