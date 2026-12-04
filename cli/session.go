package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jim/kpgo/agent"
	"github.com/jim/kpgo/kdbx"
	"golang.org/x/term"
)

// databasePath is the database this run works on, made absolute.
func (r *runner) databasePath() (string, error) {
	configured := r.dbFlag
	if configured == "" {
		configured = r.env("DATABASE")
	}
	if configured == "" {
		return "", errors.New("no database; set KPGO_DATABASE or pass -d, or make one with: kpgo init <file>")
	}
	return absolutePath(configured)
}

// credentials asks for what unlocks path, unless the agent already holds it.
func (r *runner) credentials(path string, client *agent.Client) (kdbx.Credentials, error) {
	var creds kdbx.Credentials
	if keyFile := r.env("KEYFILE"); keyFile != "" {
		abs, err := absolutePath(keyFile)
		if err != nil {
			return creds, err
		}
		creds.KeyFile = abs
	}

	held := false
	if client != nil {
		_, held = client.Composite(path)
	}
	if !held && !r.envBool("NO_PASSWORD") {
		pass, err := r.prompter().passphrase(fmt.Sprintf("Passphrase for %s: ", path))
		if err != nil {
			return creds, err
		}
		creds.Password = pass
	}
	return creds, nil
}

// open unlocks the database, through the agent when one is running.
func (r *runner) open() (*kdbx.DB, error) {
	path, err := r.databasePath()
	if err != nil {
		return nil, err
	}

	client := r.agent()
	if client != nil {
		defer client.Close()
	}
	creds, err := r.credentials(path, client)
	if err != nil {
		return nil, err
	}
	defer creds.Wipe()

	var opts []kdbx.OpenOption
	if client != nil {
		opts = append(opts, kdbx.WithKeyStore(client), kdbx.WithFidelityCache(client))
	}
	return kdbx.Open(path, creds, opts...)
}

// agent connects to the running agent, or returns nil when there is none.
func (r *runner) agent() *agent.Client {
	client, err := agent.Dial(r.env("AGENT_SOCKET"))
	if err != nil {
		return nil
	}
	return client
}

// save writes the database back, keeping the configured backups.
func (r *runner) save(db *kdbx.DB) error {
	count, err := r.envInt("BACKUPS", kdbx.DefaultBackupCount)
	if err != nil {
		return err
	}
	err = db.Save(kdbx.WithBackupCount(count), kdbx.WithBackupDir(r.env("BACKUP_DIR")))
	if errors.Is(err, kdbx.ErrLossy) {
		return fmt.Errorf("%w; kpgo would drop or change this:\n%s", err, db.Fidelity().Summary(10))
	}
	return err
}

// prompter asks the user for things.
//
// When standard input is a terminal, passphrases are read with echo off.
// Otherwise they are read as lines, which is what scripts and pipes expect.
// The reader is kept for the whole run, so that a second answer already in its
// buffer is not lost.
type prompter struct {
	out io.Writer
	in  *bufio.Reader
	tty bool
}

func (r *runner) prompter() *prompter {
	if r.prompts == nil {
		tty := false
		if f, ok := r.io.In.(*os.File); ok {
			tty = term.IsTerminal(int(f.Fd()))
		}
		r.prompts = &prompter{out: r.io.Err, in: bufio.NewReader(r.io.In), tty: tty}
	}
	return r.prompts
}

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

// newPassphrase asks twice and insists the answers match.
func (p *prompter) newPassphrase(prompt string) ([]byte, error) {
	first, err := p.passphrase(prompt)
	if err != nil {
		return nil, err
	}
	if !p.tty {
		return first, nil
	}
	second, err := p.passphrase("Again: ")
	if err != nil {
		return nil, err
	}
	defer clear(second)
	if string(first) != string(second) {
		clear(first)
		return nil, errors.New("the two did not match")
	}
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
	}
	return false, nil
}

// rest reads everything left on the input, through the same buffer the
// prompts read from.
func (p *prompter) rest() ([]byte, error) {
	data, err := io.ReadAll(p.in)
	if err != nil {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	return data, nil
}

func (p *prompter) line() ([]byte, error) {
	line, err := p.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}
