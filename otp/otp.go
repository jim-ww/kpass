// Package otp generates one-time passwords, in the formats KeePassXC stores and
// the authenticator apps it interoperates with expect.
package otp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"strings"
	"time"
)

// Algorithm is the hash a one-time password is derived with.
type Algorithm string

const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
	SHA512 Algorithm = "SHA512"
)

func (a Algorithm) new() (func() hash.Hash, error) {
	switch Algorithm(strings.ToUpper(string(a))) {
	case "", SHA1:
		return sha1.New, nil
	case SHA256:
		return sha256.New, nil
	case SHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", string(a))
	}
}

// Encoder turns the truncated hash into the string the user types.
type Encoder string

const (
	// Digits is the ordinary encoder: the code is a decimal number.
	Digits Encoder = ""
	// Steam is Steam Guard's encoder: five characters from its own alphabet.
	Steam Encoder = "steam"
)

const steamAlphabet = "23456789BCDFGHJKMNPQRTVWXY"

// steamDigits is fixed by Steam Guard; the digits setting does not apply.
const steamDigits = 5

// Kind distinguishes a time-based code from a counter-based one.
type Kind string

const (
	TOTP Kind = "totp"
	HOTP Kind = "hotp"
)

// Defaults, matching RFC 6238 and what KeePassXC writes.
const (
	DefaultDigits = 6
	DefaultPeriod = 30 * time.Second
)

// Config describes how to generate one entry's codes.
type Config struct {
	Kind      Kind
	Secret    []byte
	Digits    int
	Period    time.Duration // TOTP only
	Counter   uint64        // HOTP only
	Algorithm Algorithm
	Encoder   Encoder

	Issuer  string
	Account string
}

// Validate reports whether the configuration can generate codes.
func (c Config) Validate() error {
	if len(c.Secret) == 0 {
		return fmt.Errorf("no secret")
	}
	if _, err := c.Algorithm.new(); err != nil {
		return err
	}
	if c.Encoder != Digits && c.Encoder != Steam {
		return fmt.Errorf("unsupported encoder %q", string(c.Encoder))
	}
	if c.digits() < 1 || c.digits() > 10 {
		return fmt.Errorf("digits must be between 1 and 10, got %d", c.digits())
	}
	if c.Kind != HOTP && c.period() <= 0 {
		return fmt.Errorf("period must be positive, got %s", c.period())
	}
	return nil
}

func (c Config) digits() int {
	if c.Encoder == Steam {
		return steamDigits
	}
	if c.Digits == 0 {
		return DefaultDigits
	}
	return c.Digits
}

func (c Config) period() time.Duration {
	if c.Period == 0 {
		return DefaultPeriod
	}
	return c.Period
}

// Period returns the length of a code's validity window.
func (c Config) PeriodLength() time.Duration { return c.period() }

// Generate returns the code valid at the given time. For a counter-based
// configuration the time is ignored and the counter is used.
func (c Config) Generate(at time.Time) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}

	counter := c.Counter
	if c.Kind != HOTP {
		counter = uint64(at.Unix() / int64(c.period().Seconds()))
	}
	return c.generate(counter)
}

func (c Config) generate(counter uint64) (string, error) {
	newHash, err := c.Algorithm.new()
	if err != nil {
		return "", err
	}

	var block [8]byte
	binary.BigEndian.PutUint64(block[:], counter)

	mac := hmac.New(newHash, c.Secret)
	mac.Write(block[:])
	sum := mac.Sum(nil)

	// RFC 4226 dynamic truncation.
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	if c.Encoder == Steam {
		return steamCode(value), nil
	}

	mod := uint32(1)
	for range c.digits() {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", c.digits(), value%mod), nil
}

func steamCode(value uint32) string {
	var b strings.Builder
	for range steamDigits {
		b.WriteByte(steamAlphabet[value%uint32(len(steamAlphabet))])
		value /= uint32(len(steamAlphabet))
	}
	return b.String()
}

// ValidUntil returns when the current code expires. It is meaningless for a
// counter-based configuration, which returns a zero time.
func (c Config) ValidUntil(at time.Time) time.Time {
	if c.Kind == HOTP {
		return time.Time{}
	}
	period := int64(c.period().Seconds())
	return time.Unix((at.Unix()/period+1)*period, 0)
}

// DecodeSecret decodes a base32 secret as written in an otpauth URI, which is
// unpadded, may be lowercase, and is often printed in groups separated by
// spaces.
func DecodeSecret(s string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(s))
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return nil, fmt.Errorf("empty secret")
	}

	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("secret is not valid base32: %w", err)
	}
	if len(secret) == 0 {
		// A single base32 character carries five bits, which is not a byte and
		// not a secret.
		return nil, fmt.Errorf("secret %q is too short to be one", s)
	}
	return secret, nil
}

// EncodeSecret renders a secret as the unpadded base32 an otpauth URI carries.
func EncodeSecret(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}
