package autotype

import (
	"os"
	"path/filepath"
)

// writeExecutable puts a do-nothing program on the path, so that tests can see
// which tool would be chosen without any of them actually being installed.
func writeExecutable(dir, name string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o755)
}
