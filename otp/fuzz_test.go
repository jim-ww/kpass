package otp

import (
	"testing"
	"time"
)

// The settings come out of a database, which may have been written by another
// program or corrupted; parsing them must never panic.
func FuzzParse(f *testing.F) {
	f.Add("JBSWY3DPEHPK3PXP")
	f.Add("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8")
	f.Add("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")
	f.Add("key=JBSWY3DPEHPK3PXP&step=30&size=6")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		config, err := Parse(input)
		if err != nil {
			return
		}

		// Anything that parses has to produce a code, and the same code twice.
		at := time.Unix(1600000020, 0)
		first, err := config.Generate(at)
		if err != nil {
			t.Fatalf("a configuration that parsed cannot generate: %v", err)
		}
		second, err := config.Generate(at)
		if err != nil || first != second {
			t.Fatalf("the same moment gave %q then %q (%v)", first, second, err)
		}

		// And the URI it renders has to parse back to the same code.
		back, err := Parse(config.URI())
		if err != nil {
			t.Fatalf("the URI %q does not parse back: %v", config.URI(), err)
		}
		again, err := back.Generate(at)
		if err != nil || again != first {
			t.Fatalf("after a round trip the code is %q, want %q (%v)", again, first, err)
		}
	})
}

func FuzzParseLegacy(f *testing.F) {
	f.Add("JBSWY3DPEHPK3PXP", "30;6")
	f.Add("JBSWY3DPEHPK3PXP", "30;S")
	f.Add("", "")

	f.Fuzz(func(t *testing.T, seed, settings string) {
		if config, err := ParseLegacy(seed, settings); err == nil {
			config.Generate(time.Now())
		}
	})
}
