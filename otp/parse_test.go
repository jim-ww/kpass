package otp

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  Config
	}{{
		name:  "bare secret",
		input: "JBSWY3DPEHPK3PXP",
		want:  Config{Kind: TOTP, Digits: 0, Period: 0},
	}, {
		name:  "otpauth URI",
		input: "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60&algorithm=SHA256",
		want: Config{
			Kind: TOTP, Digits: 8, Period: time.Minute, Algorithm: SHA256,
			Issuer: "Example", Account: "alice@example.com",
		},
	}, {
		name:  "otpauth without issuer parameter",
		input: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP",
		want:  Config{Kind: TOTP, Issuer: "GitHub", Account: "octocat"},
	}, {
		name:  "counter based",
		input: "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=7",
		want:  Config{Kind: HOTP, Counter: 7, Issuer: "Example", Account: "alice"},
	}, {
		name:  "steam",
		input: "otpauth://totp/Steam:player?secret=JBSWY3DPEHPK3PXP&encoder=steam",
		want:  Config{Kind: TOTP, Encoder: Steam, Issuer: "Steam", Account: "player"},
	}, {
		name:  "KeeOtp settings",
		input: "key=JBSWY3DPEHPK3PXP&size=8&step=60",
		want:  Config{Kind: TOTP, Digits: 8, Period: time.Minute},
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse() = %v", err)
			}
			if got.Kind != tt.want.Kind {
				t.Errorf("Kind = %q, want %q", got.Kind, tt.want.Kind)
			}
			if got.Digits != tt.want.Digits {
				t.Errorf("Digits = %d, want %d", got.Digits, tt.want.Digits)
			}
			if got.Period != tt.want.Period {
				t.Errorf("Period = %v, want %v", got.Period, tt.want.Period)
			}
			if got.Algorithm != tt.want.Algorithm {
				t.Errorf("Algorithm = %q, want %q", got.Algorithm, tt.want.Algorithm)
			}
			if got.Encoder != tt.want.Encoder {
				t.Errorf("Encoder = %q, want %q", got.Encoder, tt.want.Encoder)
			}
			if got.Issuer != tt.want.Issuer {
				t.Errorf("Issuer = %q, want %q", got.Issuer, tt.want.Issuer)
			}
			if got.Account != tt.want.Account {
				t.Errorf("Account = %q, want %q", got.Account, tt.want.Account)
			}
			if got.Counter != tt.want.Counter {
				t.Errorf("Counter = %d, want %d", got.Counter, tt.want.Counter)
			}
			if len(got.Secret) == 0 {
				t.Error("Secret is empty")
			}
		})
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	tests := []string{
		"",
		"   ",
		"otpauth://sometype/label?secret=JBSWY3DPEHPK3PXP",
		"otpauth://totp/label?secret=not-base32!",
		"otpauth://totp/label",
		"otpauth://totp/label?secret=JBSWY3DPEHPK3PXP&digits=notanumber",
		"key=not-base32!",
		"not a secret at all!",
	}

	for _, input := range tests {
		t.Run(input, func(t *testing.T) {
			if got, err := Parse(input); err == nil {
				t.Errorf("Parse(%q) = %+v, want an error", input, got)
			}
		})
	}
}

func TestParseLegacy(t *testing.T) {
	tests := []struct {
		name     string
		seed     string
		settings string
		want     Config
	}{
		{"defaults", "JBSWY3DPEHPK3PXP", "", Config{Kind: TOTP}},
		{"period and digits", "JBSWY3DPEHPK3PXP", "60;8", Config{Kind: TOTP, Period: time.Minute, Digits: 8}},
		{"steam", "JBSWY3DPEHPK3PXP", "30;S", Config{Kind: TOTP, Period: 30 * time.Second, Encoder: Steam}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseLegacy(tt.seed, tt.settings)
			if err != nil {
				t.Fatalf("ParseLegacy() = %v", err)
			}
			if got.Period != tt.want.Period || got.Digits != tt.want.Digits || got.Encoder != tt.want.Encoder {
				t.Errorf("ParseLegacy() = %+v, want %+v", got, tt.want)
			}
		})
	}

	if _, err := ParseLegacy("JBSWY3DPEHPK3PXP", "nonsense"); err == nil {
		t.Error("malformed settings were accepted")
	}
}

// TestURIRoundTrip matters because the URI is what gets written into the
// database and read back by KeePassXC and by phone authenticator apps.
func TestURIRoundTrip(t *testing.T) {
	inputs := []string{
		"otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60&algorithm=SHA256",
		"otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=7",
		"otpauth://totp/Steam:player?secret=JBSWY3DPEHPK3PXP&encoder=steam",
	}

	for _, input := range inputs {
		t.Run(input, func(t *testing.T) {
			first, err := Parse(input)
			if err != nil {
				t.Fatal(err)
			}
			second, err := Parse(first.URI())
			if err != nil {
				t.Fatalf("the generated URI %q does not parse: %v", first.URI(), err)
			}

			at := time.Unix(1600000000, 0)
			want, err := first.Generate(at)
			if err != nil {
				t.Fatal(err)
			}
			got, err := second.Generate(at)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("code after a round trip = %q, want %q", got, want)
			}
		})
	}
}
