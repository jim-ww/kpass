package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jim/kpass/kdbx"
)

var editCmd = &command{
	name:    "edit",
	args:    "<entry>",
	summary: "Edit an entry in $EDITOR, creating it if it is new",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		args, err := r.parse(fs, args, 1, 1)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		entry, err := db.Entry(args[0])
		isNew := errors.Is(err, kdbx.ErrNotFound)
		if err != nil && !isNew {
			return err
		}

		var current form
		path := args[0]
		if !isNew {
			current = entryForm(entry, false)
			path = entry.Path()
			if err := checkRepresentable(current); err != nil {
				return fmt.Errorf("%s cannot be edited as text: %w", path, err)
			}
		} else {
			current.fields = []formField{{key: "username"}, {key: "url"}}
		}

		var attachments []string
		if !isNew {
			attachments = attachmentNames(entry)
		}
		f, edited, err := r.editForm(path, current, attachments)
		if err != nil {
			return err
		}
		if !edited {
			fmt.Fprintln(r.io.Err, "No changes.")
			return nil
		}

		if isNew {
			if entry, err = createEntry(db, path); err != nil {
				return err
			}
		}
		changed, err := applyForm(entry, f)
		if err != nil {
			return err
		}
		if !changed && !isNew {
			fmt.Fprintln(r.io.Err, "No changes.")
			return nil
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Saved %s\n", entry.Path())
		return nil
	},
}

// checkRepresentable makes sure a form reads back exactly as it was, so that
// nobody edits a view of an entry that would quietly lose something.
func checkRepresentable(f form) error {
	back, err := parseForm(f.String())
	if err != nil {
		return err
	}
	if back.password != f.password {
		return errors.New("the password does not survive being written out")
	}
	if back.notes != f.notes {
		return errors.New("the notes do not survive being written out")
	}
	if len(back.fields) != len(f.fields) {
		return errors.New("a field does not survive being written out")
	}
	for i := range f.fields {
		if back.fields[i].key != f.fields[i].key || back.fields[i].value != f.fields[i].value {
			return fmt.Errorf("the field %q does not survive being written out", f.fields[i].key)
		}
	}
	return nil
}

// editForm opens the form in the user's editor until it comes back readable,
// or empty to give up. Reading includes applying it to a scratch check of the
// values that mean something, so mistakes there go back to the editor too.
func (r *runner) editForm(path string, current form, attachments []string) (form, bool, error) {
	header := editHeader(path, attachments)
	body := current.String()
	problem := ""

	for {
		text := header + problem + body
		edited, err := r.edit(text)
		if err != nil {
			return form{}, false, err
		}
		if bytes.Equal(edited, []byte(text)) && problem == "" {
			return current, false, nil
		}

		body = stripComments(string(edited))
		if strings.TrimSpace(body) == "" {
			return form{}, false, errors.New("cancelled: the file was left empty")
		}
		f, err := parseForm(body)
		if err == nil {
			err = checkValues(f)
		}
		if err == nil {
			return f, true, nil
		}
		problem = describeProblem(err, header)
	}
}

// checkValues catches the mistakes applyForm would refuse, while the editor
// can still fix them.
func checkValues(f form) error {
	for _, field := range f.fields {
		if field.quoted || !isReserved(field.key) {
			continue
		}
		switch strings.ToLower(field.key) {
		case "expires":
			if field.value != "" {
				if _, err := parseTime(field.value); err != nil {
					return errorAt(field.line, "%v", err)
				}
			}
		case "otp":
			if field.value != "" {
				if err := validOTP(field.value); err != nil {
					return errorAt(field.line, "otp: %v", err)
				}
			}
		case "title", "password", "notes":
			return errorAt(field.line, "%s is not a field here; the password is the first line, the title is the entry's name and the notes follow a blank line", field.key)
		}
	}
	return nil
}

// describeProblem renders an error as the comment that goes above the body
// when the editor reopens, numbering lines as they will be in that file.
func describeProblem(err error, header string) string {
	comment := func(msg string) string {
		return "# error: " + strings.ReplaceAll(msg, "\n", "\n# ") + "\n"
	}
	var fe *formError
	if !errors.As(err, &fe) {
		return comment(err.Error())
	}
	// The line count of the comment does not depend on the number in it.
	offset := strings.Count(header, "\n") + strings.Count(comment(fe.msg), "\n")
	return comment(fmt.Sprintf("line %d: %s", fe.line+offset, fe.msg))
}

func editHeader(path string, attachments []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n", path)
	b.WriteString("# The first line is the password, then key: value fields, then a blank line\n")
	b.WriteString("# and the notes. Save an empty file to cancel.\n")
	if len(attachments) > 0 {
		fmt.Fprintf(&b, "# Attachments (change them with kpass attach): %s\n", strings.Join(attachments, ", "))
	}
	return b.String()
}

// stripComments drops the comment lines at the top, which is where the header
// and any error went.
func stripComments(text string) string {
	for strings.HasPrefix(text, "#") {
		_, rest, ok := strings.Cut(text, "\n")
		if !ok {
			return ""
		}
		text = rest
	}
	return text
}

// edit has the user change text in their editor.
func (r *runner) edit(text string) ([]byte, error) {
	if r.remote != nil {
		reply, err := r.remote.call(frame{T: frameEdit, Data: []byte(text)})
		return reply.Data, err
	}
	dir, err := r.scratchDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "entry.txt")
	defer wipe(file)

	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		return nil, err
	}
	if err := r.runEditor(file); err != nil {
		return nil, err
	}
	return os.ReadFile(file)
}

// scratchDir makes a private directory for the plaintext, in memory where the
// system offers it.
func (r *runner) scratchDir() (string, error) {
	var base string
	for _, candidate := range []string{r.getenv("XDG_RUNTIME_DIR"), "/dev/shm"} {
		if info, err := os.Stat(candidate); candidate != "" && err == nil && info.IsDir() {
			base = candidate
			break
		}
	}
	if base == "" {
		fmt.Fprintln(r.io.Err, "warning: no in-memory directory; the entry is written to the temporary directory while you edit it")
	}
	return os.MkdirTemp(base, "kpass-")
}

// wipe overwrites a file before it is removed, as far as that helps on the
// filesystem it is on.
func wipe(file string) {
	if info, err := os.Stat(file); err == nil {
		_ = os.WriteFile(file, make([]byte, info.Size()), 0o600)
	}
	_ = os.Remove(file)
}

// runEditor runs $VISUAL or $EDITOR on file, attached to the terminal.
func (r *runner) runEditor(file string) error {
	editor := r.getenv("VISUAL")
	if editor == "" {
		editor = r.getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
	}
	argv := strings.Fields(editor)
	c := exec.CommandContext(r.ctx, argv[0], append(argv[1:], file)...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("the editor failed, nothing saved: %w", err)
	}
	return nil
}
