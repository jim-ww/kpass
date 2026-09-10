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

// newPassphrase asks for a passphrase and a confirmation of it.
func (p *prompter) newPassphrase(prompt string) ([]byte, error) {
	first, err := p.passphrase(prompt)
	if err != nil {
		return nil, err
	}
	second, err := p.passphrase("Repeat: ")
	if err != nil {
		return nil, err
	}
	if string(first) != string(second) {
		clear(first)
		clear(second)
		return nil, fmt.Errorf("passphrases do not match")
	}
	clear(second)
	return first, nil
}

// confirm asks a yes/no question, defaulting to no.
func (p *prompter) confirm(question string) (bool, error) {
	fmt.Fprintf(p.out, "%s [y/N] ", question)

	answer, err := p.line()
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(string(answer))) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

// rest reads everything left on the input. It goes through the same buffered
// reader as the prompts, because whatever was typed after the passphrase is
// already sitting in that buffer.
func (p *prompter) rest() ([]byte, error) {
	content, err := io.ReadAll(p.in)
	if err != nil {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	return content, nil
}

func (p *prompter) line() ([]byte, error) {
	line, err := p.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}
