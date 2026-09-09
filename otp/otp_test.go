package otp

import (
	"testing"
	"time"
)

// The RFC 6238 test vectors, which use the ASCII secret "12345678901234567890"
// extended to the length each hash needs.
func TestRFC6238(t *testing.T) {
	sha1Secret := []byte("12345678901234567890")
	sha256Secret := []byte("12345678901234567890123456789012")
	sha512Secret := []byte("1234567890123456789012345678901234567890123456789012345678901234")

	tests := []struct {
		seconds   int64
		algorithm Algorithm
		secret    []byte
		want      string
	}{
		{59, SHA1, sha1Secret, "94287082"},
		{59, SHA256, sha256Secret, "46119246"},
		{59, SHA512, sha512Secret, "90693936"},
		{1111111109, SHA1, sha1Secret, "07081804"},
		{1111111111, SHA1, sha1Secret, "14050471"},
		{1234567890, SHA1, sha1Secret, "89005924"},
		{2000000000, SHA1, sha1Secret, "69279037"},
		{20000000000, SHA1, sha1Secret, "65353130"},
		{1111111109, SHA256, sha256Secret, "68084774"},
		{1111111109, SHA512, sha512Secret, "25091201"},
	}

	for _, tt := range tests {
		c := Config{Kind: TOTP, Secret: tt.secret, Digits: 8, Algorithm: tt.algorithm}
		got, err := c.Generate(time.Unix(tt.seconds, 0))
		if err != nil {
			t.Fatalf("Generate() = %v", err)
		}
		if got != tt.want {
			t.Errorf("Generate(%d, %s) = %q, want %q", tt.seconds, tt.algorithm, got, tt.want)
		}
	}
}

// The RFC 4226 test vectors for counter-based codes.
func TestRFC4226(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}

	for counter, code := range want {
		c := Config{Kind: HOTP, Secret: secret, Counter: uint64(counter)}
		got, err := c.Generate(time.Time{})
		if err != nil {
			t.Fatalf("Generate() = %v", err)
		}
		if got != code {
			t.Errorf("counter %d = %q, want %q", counter, got, code)
		}
	}
}

func TestSteamEncoder(t *testing.T) {
	secret, err := DecodeSecret("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}

	c := Config{Kind: TOTP, Secret: secret, Encoder: Steam}
	code, err := c.Generate(time.Unix(1600000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != steamDigits {
		t.Errorf("Steam code %q is %d characters, want %d", code, len(code), steamDigits)
	}
	for _, r := range code {
		if !containsRune(steamAlphabet, r) {
			t.Errorf("Steam code %q contains %q, which is not in its alphabet", code, r)
		}
	}
}

func containsRune(s string, r rune) bool {
	for _, c := range s {
		if c == r {
			return true
		}
	}
	return false
}

func TestCodeChangesWithThePeriod(t *testing.T) {
	secret, _ := DecodeSecret("JBSWY3DPEHPK3PXP")
	c := Config{Kind: TOTP, Secret: secret}

	// 1600000020 is a multiple of the default 30 second period, so it is the
	// start of a window.
	first, _ := c.Generate(time.Unix(1600000020, 0))
	same, _ := c.Generate(time.Unix(1600000049, 0))
	next, _ := c.Generate(time.Unix(1600000050, 0))

	if first != same {
		t.Errorf("the code changed inside its period: %q then %q", first, same)
	}
	if first == next {
		t.Errorf("the code did not change at the period boundary: %q", first)
	}
}

func TestValidUntil(t *testing.T) {
	secret, _ := DecodeSecret("JBSWY3DPEHPK3PXP")
	c := Config{Kind: TOTP, Secret: secret}

	at := time.Unix(1600000010, 0)
	if got, want := c.ValidUntil(at), time.Unix(1600000020, 0); !got.Equal(want) {
		t.Errorf("ValidUntil() = %v, want %v", got, want)
	}
	if got := (Config{Kind: HOTP, Secret: secret}).ValidUntil(at); !got.IsZero() {
		t.Errorf("ValidUntil() for a counter-based code = %v, want the zero time", got)
	}
}

func TestValidate(t *testing.T) {
	secret, _ := DecodeSecret("JBSWY3DPEHPK3PXP")

	tests := []struct {
		name string
		c    Config
	}{
		{"no secret", Config{Kind: TOTP}},
		{"unknown algorithm", Config{Kind: TOTP, Secret: secret, Algorithm: "MD5"}},
		{"unknown encoder", Config{Kind: TOTP, Secret: secret, Encoder: "base64"}},
		{"too many digits", Config{Kind: TOTP, Secret: secret, Digits: 20}},
		{"negative period", Config{Kind: TOTP, Secret: secret, Period: -time.Second}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.c.Validate(); err == nil {
				t.Error("Validate() accepted an unusable configuration")
			}
			if _, err := tt.c.Generate(time.Now()); err == nil {
				t.Error("Generate() accepted an unusable configuration")
			}
		})
	}
}

func TestDecodeSecret(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"plain", "JBSWY3DPEHPK3PXP", false},
		{"lowercase", "jbswy3dpehpk3pxp", false},
		{"grouped", "JBSW Y3DP EHPK 3PXP", false},
		{"padded", "JBSWY3DPEHPK3PXP====", false},
		{"empty", "", true},
		{"not base32", "not base32!", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeSecret(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("DecodeSecret(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if err == nil && len(got) == 0 {
				t.Error("DecodeSecret() returned an empty secret without an error")
			}
		})
	}
}

func TestSecretRoundTrip(t *testing.T) {
	const encoded = "JBSWY3DPEHPK3PXP"
	secret, err := DecodeSecret(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got := EncodeSecret(secret); got != encoded {
		t.Errorf("EncodeSecret(DecodeSecret(%q)) = %q", encoded, got)
	}
}
