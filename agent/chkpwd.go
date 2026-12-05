package agent

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
)

// LoginPasswordCheck returns a check of the user's login password through
// unix_chkpwd, the helper PAM itself uses: it may read the password database,
// and only answers for the user who runs it. It returns nil where there is no
// such helper.
func LoginPasswordCheck() func([]byte) error {
	for _, path := range []string{"/run/wrappers/bin/unix_chkpwd", "/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd", "/usr/bin/unix_chkpwd"} {
		if _, err := os.Stat(path); err == nil {
			return func(password []byte) error { return runChkpwd(path, password) }
		}
	}
	return nil
}

func runChkpwd(path string, password []byte) error {
	u, err := user.Current()
	if err != nil {
		return err
	}
	input := append(bytes.Clone(password), 0)
	defer clear(input)

	c := exec.Command(path, u.Username, "nonull")
	c.Stdin = bytes.NewReader(input)
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
