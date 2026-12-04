package kdbx

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jim/kpass/otp"
)

func TestSetAndReadTOTP(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if entry.HasTOTP() {
		t.Fatal("the fixture entry already has a one-time password")
	}
	if _, err := entry.TOTP(); !errors.Is(err, ErrNotFound) {
		t.Errorf("TOTP() error = %v, want ErrNotFound", err)
	}

	secret, err := otp.DecodeSecret("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP, Secret: secret}); err != nil {
		t.Fatalf("SetTOTP() = %v", err)
	}

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	entry, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	config, err := entry.TOTP()
	if err != nil {
		t.Fatalf("TOTP() after a save = %v", err)
	}
	at := time.Unix(1600000020, 0)
	got, err := config.Generate(at)
	if err != nil {
		t.Fatal(err)
	}
	want, err := otp.Config{Kind: otp.TOTP, Secret: secret}.Generate(at)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("code after a save = %q, want %q", got, want)
	}
}

// TestTOTPIsProtected keeps the secret out of the plaintext parts of the file:
// anyone who can read the seed can generate codes forever.
func TestTOTPIsProtected(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	secret, _ := otp.DecodeSecret("JBSWY3DPEHPK3PXP")
	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP, Secret: secret}); err != nil {
		t.Fatal(err)
	}

	for f := range entry.Fields() {
		if f.Key == FieldOTP && !f.Protected {
			t.Error("the otp field is not marked protected")
		}
	}
}

// TestTOTPLabelDefaults checks the URI is useful in an authenticator app even
// when the caller gives no label of its own.
func TestTOTPLabelDefaults(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	secret, _ := otp.DecodeSecret("JBSWY3DPEHPK3PXP")
	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP, Secret: secret}); err != nil {
		t.Fatal(err)
	}

	config, err := entry.TOTP()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := config.Account, "alice2"; got != want {
		t.Errorf("Account = %q, want the entry's username %q", got, want)
	}
	if got, want := config.Issuer, "Example"; got != want {
		t.Errorf("Issuer = %q, want the entry's title %q", got, want)
	}
}

func TestReadsLegacyTOTPFields(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	entry.SetProtectedField(FieldTOTPSeed, "JBSWY3DPEHPK3PXP")
	entry.SetField(FieldTOTPSettings, "30;8")

	config, err := entry.TOTP()
	if err != nil {
		t.Fatalf("TOTP() = %v", err)
	}
	if got, want := config.Digits, 8; got != want {
		t.Errorf("Digits = %d, want %d", got, want)
	}
}

// TestSetTOTPReplacesLegacyFields keeps an entry from ending up with two sets of
// settings that could drift apart.
func TestSetTOTPReplacesLegacyFields(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	entry.SetProtectedField(FieldTOTPSeed, "JBSWY3DPEHPK3PXP")
	entry.SetField(FieldTOTPSettings, "30;8")

	secret, _ := otp.DecodeSecret("NBSWY3DPEHPK3PXP")
	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP, Secret: secret}); err != nil {
		t.Fatal(err)
	}

	if entry.HasField(FieldTOTPSeed) || entry.HasField(FieldTOTPSettings) {
		t.Error("the legacy fields were left behind")
	}
}

func TestRemoveTOTP(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if entry.RemoveTOTP() {
		t.Error("RemoveTOTP() reported removing something from an entry with no code")
	}

	secret, _ := otp.DecodeSecret("JBSWY3DPEHPK3PXP")
	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP, Secret: secret}); err != nil {
		t.Fatal(err)
	}
	if !entry.RemoveTOTP() {
		t.Error("RemoveTOTP() reported nothing to remove")
	}
	if entry.HasTOTP() {
		t.Error("the entry still has a one-time password")
	}
}

func TestSetTOTPRejectsUnusableSettings(t *testing.T) {
	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP}); err == nil {
		t.Error("SetTOTP() accepted a configuration with no secret")
	}
}

// TestKeePassXCGeneratesTheSameCode is the check that matters: a code set up
// here has to be the code KeePassXC shows, or the two disagree about an account
// the user cannot log into twice.
func TestKeePassXCGeneratesTheSameCode(t *testing.T) {
	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	db := openFixture(t)
	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := otp.DecodeSecret("JBSWY3DPEHPK3PXP")
	if err := entry.SetTOTP(otp.Config{Kind: otp.TOTP, Secret: secret}); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	config, err := entry.TOTP()
	if err != nil {
		t.Fatal(err)
	}

	// Generate on both sides within one period, and retry once if the period
	// rolls over between the two.
	for range 2 {
		now := time.Now()
		want, err := config.Generate(now)
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(bin, "show", "-q", "-t", db.Path(), "Work/Example")
		cmd.Stdin = strings.NewReader(fixturePass + "\n")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("keepassxc-cli could not generate a code: %v", err)
		}
		got := strings.TrimSpace(string(out))

		if got == want {
			return
		}
		if time.Now().Before(config.ValidUntil(now)) {
			t.Fatalf("keepassxc-cli generated %q, want %q", got, want)
		}
	}
	t.Skip("the code period kept rolling over during the comparison")
}
