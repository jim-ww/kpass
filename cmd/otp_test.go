package cmd

import (
	"strings"
	"testing"
)

func TestOTPSetAndShow(t *testing.T) {
	db := writable(t)

	out, _, err := runInput(t, db, "", "otp", "set", "Work/Example", "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("otp set = %v", err)
	}
	if code := strings.TrimSpace(out); len(code) != 6 {
		t.Fatalf("otp set printed %q, want a six digit code", code)
	}

	// The commands are compared with each other rather than with a code from
	// earlier: a code lasts thirty seconds, and a test that straddles the
	// boundary is not reporting a bug.
	for range 2 {
		first, _, err := runInput(t, db, "", "otp", "Work/Example")
		if err != nil {
			t.Fatalf("otp = %v", err)
		}
		second, _, err := runInput(t, db, "", "show", "-t", "Work/Example")
		if err != nil {
			t.Fatalf("show -t = %v", err)
		}

		if strings.TrimSpace(first) == strings.TrimSpace(second) {
			return
		}
	}
	t.Error("otp and show -t kept disagreeing about the code")
}

func TestOTPFromURI(t *testing.T) {
	db := writable(t)

	const uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&issuer=Example"
	if _, _, err := runInput(t, db, "", "otp", "set", "Work/Example", uri); err != nil {
		t.Fatalf("otp set = %v", err)
	}

	out, _, err := runInput(t, db, "", "otp", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out); len(got) != 8 {
		t.Errorf("code %q is not eight digits, so the URI's settings were lost", got)
	}

	stored, err := run(t, db, "otp", "Work/Example", "--uri")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"digits=8", "period=60", "issuer=Example"} {
		if !strings.Contains(stored, want) {
			t.Errorf("stored URI %q is missing %q", strings.TrimSpace(stored), want)
		}
	}
}

func TestOTPFlagsOverrideTheURI(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "otp", "set", "Work/Example",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6", "--digits", "8", "--period", "60s"); err != nil {
		t.Fatalf("otp set = %v", err)
	}

	out, err := run(t, db, "otp", "Work/Example", "--uri")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "digits=8") || !strings.Contains(out, "period=60") {
		t.Errorf("flags did not override the URI: %q", strings.TrimSpace(out))
	}
}

func TestOTPSteam(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "otp", "set", "Work/Example", "JBSWY3DPEHPK3PXP", "--steam"); err != nil {
		t.Fatalf("otp set = %v", err)
	}

	out, _, err := runInput(t, db, "", "otp", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSpace(out)
	if len(code) != 5 {
		t.Errorf("Steam code %q is not five characters", code)
	}
	if strings.ContainsAny(code, "01AEIOSUZ") {
		t.Errorf("code %q uses characters outside the Steam alphabet", code)
	}
}

func TestOTPRemove(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "otp", "set", "Work/Example", "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInput(t, db, "", "otp", "rm", "Work/Example"); err != nil {
		t.Fatalf("otp rm = %v", err)
	}
	if _, err := run(t, db, "otp", "Work/Example"); err == nil {
		t.Error("a code was generated after the settings were removed")
	}
	if _, _, err := runInput(t, db, "", "otp", "rm", "Work/Example"); err == nil {
		t.Error("removing settings that are not there was accepted")
	}
}

func TestOTPOnEntryWithout(t *testing.T) {
	if _, err := run(t, fixture, "otp", "Work/Servers/host1"); err == nil {
		t.Error("an entry without one-time passwords produced a code")
	}
}

func TestOTPRejectsBadSecret(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "otp", "set", "Work/Example", "not base32!"); err == nil {
		t.Error("an invalid secret was accepted")
	}
}

func TestAddWithTOTP(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "add", "Personal/Site", "--totp", "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("add = %v", err)
	}
	out, _, err := runInput(t, db, "", "otp", "Personal/Site")
	if err != nil {
		t.Fatalf("otp = %v\n%s", err, out)
	}
	if len(strings.TrimSpace(out)) != 6 {
		t.Errorf("code %q is not six digits", strings.TrimSpace(out))
	}
}

// TestShowHidesTOTPSettings keeps the raw settings out of an ordinary listing:
// what a reader wants to know is that there is a code, not how it is derived.
func TestShowHidesTOTPSettings(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "otp", "set", "Work/Example", "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "JBSWY3DPEHPK3PXP") {
		t.Errorf("the secret appeared in an ordinary show:\n%s", out)
	}
	if !strings.Contains(out, "TOTP:") {
		t.Errorf("show does not mention that the entry has a code:\n%s", out)
	}

	revealed, err := run(t, db, "show", "-s", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(revealed, "otpauth://") {
		t.Errorf("show -s does not reveal the settings:\n%s", revealed)
	}
}
