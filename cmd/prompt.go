package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// prompter asks the user for secrets.
//
// When standard input is a terminal, passphrases are read from it with echo
// disabled. Otherwise they are read as lines from the command's input, which is
// how keepassxc-cli behaves and what scripts, pipes and tests expect. The
// buffered reader is kept across calls so that a second line is still there
// when a command needs two answers.
type prompter struct {
	out io.Writer
	in  *bufio.Reader
	tty bool
}

func newPrompter(cmd *cobra.Command) *prompter {
	return &prompter{
		out: cmd.ErrOrStderr(),
		in:  bufio.NewReader(cmd.InOrStdin()),
		tty: term.IsTerminal(int(os.Stdin.Fd())),
	}
}

// passphrase asks for a single passphrase.
func (p *prompter) passphrase(prompt string) ([]byte, error) {
	if !p.tty {
		return p.line()
	}

	fmt.Fprint(p.out, prompt)
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(p.out)
	if err != nil {
		return nil, fmt.Errorf("reading passphrase: %w", err)
	}
	return pass, nil
}

func (p *prompter) line() ([]byte, error) {
	line, err := p.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}
