package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jim/kpgo/kdbx"
)

// findEntry looks an entry up and, when there is no such entry, says what there
// might have been instead: a mistyped path is the most common reason a command
// fails, and the answer is nearly always on screen already.
func findEntry(db *kdbx.DB, path string) (*kdbx.Entry, error) {
	entry, err := db.Entry(path)
	if err == nil {
		return entry, nil
	}
	if !errors.Is(err, kdbx.ErrNotFound) {
		return nil, err
	}

	// A group is a common thing to name by mistake, and there is a command for
	// looking inside one.
	if _, groupErr := db.Group(path); groupErr == nil {
		return nil, fmt.Errorf("%q is a group; use \"kpgo ls %s\" to see what is in it", path, path)
	}

	if suggestions := db.Suggest(path, 3); len(suggestions) > 0 {
		return nil, fmt.Errorf("%w\n\nDid you mean:\n  %s", err, strings.Join(suggestions, "\n  "))
	}
	return nil, err
}
