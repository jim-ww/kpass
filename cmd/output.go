package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
)

// entryView is how an entry is rendered for a machine to read. Protected values
// are only included when the user asked for them, so that piping a listing
// somewhere does not quietly include every password.
type entryView struct {
	Path        string            `json:"path"`
	Title       string            `json:"title"`
	Username    string            `json:"username,omitempty"`
	Password    string            `json:"password,omitempty"`
	URL         string            `json:"url,omitempty"`
	Notes       string            `json:"notes,omitempty"`
	Group       string            `json:"group"`
	UUID        string            `json:"uuid"`
	Tags        []string          `json:"tags,omitempty"`
	Icon        int64             `json:"icon"`
	Fields      map[string]string `json:"fields,omitempty"`
	TOTP        bool              `json:"totp"`
	Expired     bool              `json:"expired,omitempty"`
	Expires     time.Time         `json:"expires,omitzero"`
	Created     time.Time         `json:"created,omitzero"`
	Modified    time.Time         `json:"modified,omitzero"`
	Attachments []attachmentView  `json:"attachments,omitempty"`
	InTrash     bool              `json:"in_recycle_bin,omitempty"`
}

type attachmentView struct {
	Name string `json:"name"`
	Size int    `json:"size"`
}

// viewOf renders an entry. Secrets are included only when reveal is set.
func viewOf(entry *kdbx.Entry, reveal bool) entryView {
	uuid := entry.UUID()
	view := entryView{
		Path:     entry.Path(),
		Title:    entry.Title(),
		Username: entry.Username(),
		URL:      entry.URL(),
		Notes:    entry.Notes(),
		Group:    entry.Group().Path(),
		UUID:     fmt.Sprintf("%x", uuid[:]),
		Tags:     entry.Tags(),
		Icon:     entry.Icon(),
		TOTP:     entry.HasTOTP(),
		Expired:  entry.Expired(),
		Created:  entry.Created(),
		Modified: entry.Modified(),
		InTrash:  entry.InRecycleBin(),
	}
	if at, ok := entry.Expires(); ok {
		view.Expires = at
	}
	if reveal {
		view.Password = entry.Password()
	}

	for field := range entry.Fields() {
		if field.Standard() || kdbx.IsTOTPField(field.Key) {
			continue
		}
		if field.Protected && !reveal {
			continue
		}
		if view.Fields == nil {
			view.Fields = map[string]string{}
		}
		view.Fields[field.Key] = field.Value
	}

	if attachments, err := entry.Attachments(); err == nil {
		for _, a := range attachments {
			view.Attachments = append(view.Attachments, attachmentView{Name: a.Name, Size: a.Size})
		}
	}
	return view
}

// writeJSON prints a value as indented JSON, which is what every --json flag
// here produces.
func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// addOutputFlags declares the flags a read command shares.
func addOutputFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("json", false, "print as JSON")
}

// asJSON reports whether the caller asked for JSON.
func asJSON(cmd *cobra.Command) bool {
	on, _ := cmd.Flags().GetBool("json")
	return on
}
