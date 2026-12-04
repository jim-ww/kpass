package cli

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jim/kpass/kdbx"
	"github.com/jim/kpass/otp"
)

// timeLayout is how expiry times are written in a form.
const timeLayout = "2006-01-02 15:04:05"

// entryForm renders an entry as a form. For showing, the one-time password is
// the current code; for editing, it is the setting that produces it.
func entryForm(e *kdbx.Entry, forShow bool) form {
	f := form{password: e.Password(), notes: e.Notes()}
	add := func(key, value string, quoted bool) {
		f.fields = append(f.fields, formField{key: key, value: value, quoted: quoted})
	}

	add("username", e.Username(), false)
	add("url", e.URL(), false)
	if tags := e.Tags(); len(tags) > 0 {
		add("tags", strings.Join(tags, ", "), false)
	}
	if at, ok := e.Expires(); ok {
		add("expires", at.Local().Format(timeLayout), false)
	}

	if forShow && e.HasTOTP() {
		add("otp", currentCode(e), false)
	}
	for field := range e.Fields() {
		switch {
		case field.Standard():
		case forShow && kdbx.IsTOTPField(field.Key):
		case field.Key == kdbx.FieldOTP:
			add("otp", field.Value, false)
		default:
			add(field.Key, field.Value, isReserved(field.Key))
		}
	}

	if forShow {
		if names := attachmentNames(e); len(names) > 0 {
			add("attachments", strings.Join(names, ", "), false)
		}
	}
	return f
}

func currentCode(e *kdbx.Entry) string {
	config, err := e.TOTP()
	if err != nil {
		return "(" + err.Error() + ")"
	}
	code, err := config.Generate(time.Now())
	if err != nil {
		return "(" + err.Error() + ")"
	}
	return code
}

func attachmentNames(e *kdbx.Entry) []string {
	attachments, err := e.Attachments()
	if err != nil {
		return nil
	}
	names := make([]string, len(attachments))
	for i, a := range attachments {
		names[i] = a.Name
	}
	return names
}

// applyForm changes an entry to match a form, touching only what differs so
// that an unchanged field keeps its protection and the entry its history.
// It reports whether anything changed.
func applyForm(e *kdbx.Entry, f form) (bool, error) {
	// A deleted line clears its field, as for any other field.
	want := map[string]string{kdbx.FieldUsername: "", kdbx.FieldURL: ""}
	var custom []string
	var tags, expires, otpValue *string

	for _, field := range f.fields {
		value := field.value
		if field.quoted || !isReserved(field.key) {
			want[field.key] = value
			custom = append(custom, field.key)
			continue
		}
		switch strings.ToLower(field.key) {
		case "username":
			want[kdbx.FieldUsername] = value
		case "url":
			want[kdbx.FieldURL] = value
		case "tags":
			tags = &value
		case "expires":
			expires = &value
		case "otp":
			otpValue = &value
		default:
			return false, errorAt(field.line, "%s is not a field here; the password is the first line, the title is the entry's name and the notes follow a blank line", field.key)
		}
	}
	want[kdbx.FieldPassword] = f.password
	want[kdbx.FieldNotes] = f.notes

	// Everything is checked before anything changes.
	var expiry time.Time
	if expires != nil && *expires != "" {
		at, err := parseTime(*expires)
		if err != nil {
			return false, err
		}
		expiry = at
	}
	var otpConfig otp.Config
	if otpValue != nil && *otpValue != "" && *otpValue != e.Field(kdbx.FieldOTP) {
		config, err := otp.Parse(*otpValue)
		if err != nil {
			return false, fmt.Errorf("otp: %w", err)
		}
		otpConfig = config
	}

	changed := false
	change := func() {
		if !changed {
			e.PushHistory()
			changed = true
		}
	}

	for _, key := range []string{kdbx.FieldUsername, kdbx.FieldPassword, kdbx.FieldURL, kdbx.FieldNotes} {
		if value, ok := want[key]; ok && value != e.Field(key) {
			change()
			e.SetField(key, value)
		}
	}
	for _, key := range custom {
		if !e.HasField(key) || e.Field(key) != want[key] {
			change()
			e.SetField(key, want[key])
		}
	}
	var removed []string
	for field := range e.Fields() {
		_, kept := want[field.Key]
		if !field.Standard() && !kept && field.Key != kdbx.FieldOTP {
			removed = append(removed, field.Key)
		}
	}
	for _, key := range removed {
		change()
		e.RemoveField(key)
	}

	var newTags []string
	if tags != nil {
		newTags = splitTags(*tags)
	}
	if !slices.Equal(newTags, e.Tags()) {
		change()
		e.SetTags(newTags)
	}

	current, has := e.Expires()
	switch {
	case expiry.IsZero() && has:
		change()
		e.ClearExpiry()
	case !expiry.IsZero() && (!has || !current.Equal(expiry)):
		change()
		e.SetExpiry(expiry)
	}

	switch {
	case otpValue == nil || *otpValue == "":
		if e.HasField(kdbx.FieldOTP) {
			change()
			e.RemoveField(kdbx.FieldOTP)
		}
	case *otpValue != e.Field(kdbx.FieldOTP):
		change()
		if err := e.SetTOTP(otpConfig); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func validOTP(s string) error {
	_, err := otp.Parse(s)
	return err
}

func splitTags(s string) []string {
	var tags []string
	for tag := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == ';' }) {
		if tag = strings.TrimSpace(tag); tag != "" && !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	return tags
}

// parseTime reads an expiry time as a form writes it, or just a date.
func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{timeLayout, "2006-01-02 15:04", "2006-01-02", time.RFC3339} {
		if at, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("expires: %q is not a date like 2030-12-31 or 2030-12-31 23:59", s)
}

// fieldValue returns one field of an entry the way show prints it alone.
// The names a form gives meaning to come first; after that a custom field by
// its exact name, or by a name differing only in case if just one matches.
func fieldValue(e *kdbx.Entry, name string) (string, error) {
	switch strings.ToLower(name) {
	case "password":
		return e.Password(), nil
	case "username":
		return e.Username(), nil
	case "url":
		return e.URL(), nil
	case "notes":
		return e.Notes(), nil
	case "title":
		return e.Title(), nil
	case "tags":
		return strings.Join(e.Tags(), ", "), nil
	case "expires":
		if at, ok := e.Expires(); ok {
			return at.Local().Format(timeLayout), nil
		}
		return "", nil
	case "otp":
		config, err := e.TOTP()
		if err != nil {
			return "", err
		}
		return config.Generate(time.Now())
	}

	if e.HasField(name) {
		return e.Field(name), nil
	}
	var matches []string
	for field := range e.Fields() {
		if strings.EqualFold(field.Key, name) {
			matches = append(matches, field.Key)
		}
	}
	if len(matches) == 1 {
		return e.Field(matches[0]), nil
	}

	var names []string
	for field := range e.Fields() {
		if !field.Standard() {
			names = append(names, field.Key)
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("%s has no field %q", e.Path(), name)
	}
	return "", fmt.Errorf("%s has no field %q; its own fields are: %s", e.Path(), name, strings.Join(names, ", "))
}
