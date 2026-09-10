package otp

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Parse reads a one-time password configuration from any of the forms KeePass
// clients store it in:
//
//   - an otpauth:// URI, as produced by scanning a setup QR code;
//   - KeeOtp's "key=SECRET&step=30&size=6" query string;
//   - a bare base32 secret, which means the defaults.
func Parse(s string) (Config, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Config{}, fmt.Errorf("empty one-time password configuration")
	}

	switch {
	case strings.HasPrefix(strings.ToLower(s), "otpauth://"):
		return parseURI(s)
	case strings.Contains(s, "=") && strings.Contains(s, "key="):
		return parseKeeOtp(s)
	default:
		secret, err := DecodeSecret(s)
		if err != nil {
			return Config{}, err
		}
		c := Config{Kind: TOTP, Secret: secret}
		return c, c.Validate()
	}
}

func parseURI(raw string) (Config, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Config{}, fmt.Errorf("parsing otpauth URI: %w", err)
	}

	c := Config{Kind: Kind(strings.ToLower(u.Host))}
	if c.Kind != TOTP && c.Kind != HOTP {
		return Config{}, fmt.Errorf("unsupported otpauth type %q", u.Host)
	}

	// The label is "Issuer:Account" or just "Account".
	label := strings.TrimPrefix(u.Path, "/")
	if issuer, account, found := strings.Cut(label, ":"); found {
		c.Issuer, c.Account = issuer, strings.TrimSpace(account)
	} else {
		c.Account = label
	}

	q := u.Query()
	if c.Secret, err = DecodeSecret(q.Get("secret")); err != nil {
		return Config{}, err
	}
	if issuer := q.Get("issuer"); issuer != "" {
		c.Issuer = issuer
	}
	if algorithm := q.Get("algorithm"); algorithm != "" {
		c.Algorithm = Algorithm(strings.ToUpper(algorithm))
	}
	if encoder := q.Get("encoder"); encoder != "" {
		c.Encoder = Encoder(strings.ToLower(encoder))
	}
	if c.Digits, err = optionalInt(q.Get("digits"), 0); err != nil {
		return Config{}, fmt.Errorf("digits: %w", err)
	}
	// Steam's code length is sometimes written in the digits parameter; the
	// encoder is what decides, so a mismatch is not an error.
	if c.Digits == steamDigits && c.Encoder == Digits && strings.EqualFold(c.Issuer, "steam") {
		c.Encoder = Steam
	}

	seconds, err := optionalInt(q.Get("period"), 0)
	if err != nil {
		return Config{}, fmt.Errorf("period: %w", err)
	}
	c.Period = time.Duration(seconds) * time.Second

	counter, err := optionalInt(q.Get("counter"), 0)
	if err != nil {
		return Config{}, fmt.Errorf("counter: %w", err)
	}
	c.Counter = uint64(counter)

	return c, c.Validate()
}

// parseKeeOtp reads the query-string form KeeOtp and older KeePassXC versions
// write into the "otp" attribute.
func parseKeeOtp(raw string) (Config, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return Config{}, fmt.Errorf("parsing one-time password settings: %w", err)
	}

	c := Config{Kind: TOTP}
	if c.Secret, err = DecodeSecret(values.Get("key")); err != nil {
		return Config{}, err
	}
	if c.Digits, err = optionalInt(values.Get("size"), 0); err != nil {
		return Config{}, fmt.Errorf("size: %w", err)
	}
	seconds, err := optionalInt(values.Get("step"), 0)
	if err != nil {
		return Config{}, fmt.Errorf("step: %w", err)
	}
	c.Period = time.Duration(seconds) * time.Second

	if strings.EqualFold(values.Get("otpHashMode"), "sha256") {
		c.Algorithm = SHA256
	} else if strings.EqualFold(values.Get("otpHashMode"), "sha512") {
		c.Algorithm = SHA512
	}

	return c, c.Validate()
}

// ParseLegacy reads the "TOTP Seed" and "TOTP Settings" attribute pair that
// KeeOtp and the KeePass TOTP plugins use. Settings are "period;digits", where
// digits may be "S" for Steam.
func ParseLegacy(seed, settings string) (Config, error) {
	secret, err := DecodeSecret(seed)
	if err != nil {
		return Config{}, err
	}
	c := Config{Kind: TOTP, Secret: secret}

	if settings = strings.TrimSpace(settings); settings != "" {
		period, digits, found := strings.Cut(settings, ";")
		if !found {
			return Config{}, fmt.Errorf("TOTP settings %q are not in period;digits form", settings)
		}

		seconds, err := optionalInt(strings.TrimSpace(period), 0)
		if err != nil {
			return Config{}, fmt.Errorf("TOTP period: %w", err)
		}
		c.Period = time.Duration(seconds) * time.Second

		if digits = strings.TrimSpace(digits); strings.EqualFold(digits, "S") {
			c.Encoder = Steam
		} else if c.Digits, err = optionalInt(digits, 0); err != nil {
			return Config{}, fmt.Errorf("TOTP digits: %w", err)
		}
	}

	return c, c.Validate()
}

// URI renders the configuration as an otpauth URI, the form KeePassXC writes and
// every authenticator app can read.
func (c Config) URI() string {
	kind := c.Kind
	if kind == "" {
		kind = TOTP
	}

	label := c.Account
	if c.Issuer != "" {
		label = c.Issuer + ":" + c.Account
	}

	q := url.Values{}
	q.Set("secret", EncodeSecret(c.Secret))
	if c.Issuer != "" {
		q.Set("issuer", c.Issuer)
	}
	if c.Algorithm != "" && c.Algorithm != SHA1 {
		q.Set("algorithm", string(c.Algorithm))
	}
	if c.Encoder == Steam {
		q.Set("encoder", string(Steam))
	}
	q.Set("digits", strconv.Itoa(c.digits()))
	if kind == HOTP {
		q.Set("counter", strconv.FormatUint(c.Counter, 10))
	} else {
		q.Set("period", strconv.Itoa(int(c.period().Seconds())))
	}

	u := url.URL{
		Scheme:   "otpauth",
		Host:     string(kind),
		Path:     "/" + label,
		RawQuery: q.Encode(),
	}
	return u.String()
}

func optionalInt(s string, fallback int) (int, error) {
	if s == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", s)
	}
	return n, nil
}
