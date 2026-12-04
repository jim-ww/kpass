package kdbx

import (
	"fmt"

	"github.com/jim/kpass/otp"
)

// The fields KeePass clients keep one-time password settings in. KeePassXC
// writes FieldOTP; the other two are what KeeOtp and the older KeePass plugins
// use, and are read so that a database set up elsewhere works here.
const (
	FieldOTP          = "otp"
	FieldTOTPSeed     = "TOTP Seed"
	FieldTOTPSettings = "TOTP Settings"
)

// HasTOTP reports whether the entry is set up to generate one-time passwords.
func (e *Entry) HasTOTP() bool {
	return e.Field(FieldOTP) != "" || e.Field(FieldTOTPSeed) != ""
}

// TOTP returns the entry's one-time password settings.
func (e *Entry) TOTP() (otp.Config, error) {
	if raw := e.Field(FieldOTP); raw != "" {
		c, err := otp.Parse(raw)
		if err != nil {
			return otp.Config{}, fmt.Errorf("entry %q: reading its %s field: %w", e.Path(), FieldOTP, err)
		}
		return c, nil
	}

	if seed := e.Field(FieldTOTPSeed); seed != "" {
		c, err := otp.ParseLegacy(seed, e.Field(FieldTOTPSettings))
		if err != nil {
			return otp.Config{}, fmt.Errorf("entry %q: %w", e.Path(), err)
		}
		return c, nil
	}

	return otp.Config{}, fmt.Errorf("entry %q has no one-time password: %w", e.Path(), ErrNotFound)
}

// SetTOTP stores one-time password settings on the entry.
//
// They are written as an otpauth URI in the "otp" field, which is what
// KeePassXC writes and what every authenticator app can read back. Any legacy
// fields are removed, so there is only one place to look.
func (e *Entry) SetTOTP(c otp.Config) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("entry %q: %w", e.Path(), err)
	}

	// A URI without a label is valid but useless in an authenticator app, so
	// the entry's own identity fills the gap.
	if c.Account == "" {
		c.Account = e.Username()
	}
	if c.Account == "" {
		c.Account = e.Title()
	}
	if c.Issuer == "" {
		c.Issuer = e.Title()
	}

	e.RemoveField(FieldTOTPSeed)
	e.RemoveField(FieldTOTPSettings)
	e.SetProtectedField(FieldOTP, c.URI())
	return nil
}

// RemoveTOTP removes the entry's one-time password settings, reporting whether
// it had any.
func (e *Entry) RemoveTOTP() bool {
	removed := e.RemoveField(FieldOTP)
	removed = e.RemoveField(FieldTOTPSeed) || removed
	return e.RemoveField(FieldTOTPSettings) || removed
}
