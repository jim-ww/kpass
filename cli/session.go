package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/jim/kpass/agent"
	"github.com/jim/kpass/kdbx"
)

// databasePath is the database this run works on, made absolute.
func (r *runner) databasePath() (string, error) {
	configured := r.dbFlag
	if configured == "" {
		configured = r.env("DATABASE")
	}
	if configured == "" {
		return "", errors.New("no database; set KPASS_DATABASE or pass -d, or make one with: kpass init <file>")
	}
	return r.abs(configured)
}

// credentials asks for what unlocks path, unless the agent already holds it.
func (r *runner) credentials(path string, keys keyAgent) (kdbx.Credentials, error) {
	var creds kdbx.Credentials
	if keyFile := r.env("KEYFILE"); keyFile != "" {
		abs, err := r.abs(keyFile)
		if err != nil {
			return creds, err
		}
		creds.KeyFile = abs
	}

	held, locked := false, false
	if keys != nil {
		held, locked = keys.Held(path)
	}
	if locked {
		held = r.quickUnlock(keys)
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

// quickUnlock asks for the login password to unlock a locked agent. Only a
// terminal is asked, since a script's input is the database passphrase. An
// empty answer, or three wrong ones, falls back to the passphrase.
func (r *runner) quickUnlock(keys keyAgent) bool {
	p := r.prompter()
	if !p.tty {
		return false
	}
	for range 3 {
		pass, err := p.passphrase("Login password (empty for the database passphrase): ")
		if err != nil || len(pass) == 0 {
			return false
		}
		err = keys.QuickUnlock(pass)
		clear(pass)
		if err == nil {
			return true
		}
		fmt.Fprintln(r.io.Err, err)
	}
	return false
}

// open unlocks the database, with the agent's keys when running inside it.
func (r *runner) open() (*kdbx.DB, error) {
	path, err := r.databasePath()
	if err != nil {
		return nil, err
	}
	creds, err := r.credentials(path, r.keys)
	if err != nil {
		return nil, err
	}
	defer creds.Wipe()

	var opts []kdbx.OpenOption
	if r.keys != nil {
		opts = append(opts, kdbx.WithKeyStore(r.keys))
	}
	db, err := kdbx.Open(path, creds, opts...)
	if err == nil && len(creds.Password) > 0 && r.keys != nil && r.keys.QuickUnlockWanted() {
		r.offerQuickUnlock()
	}
	return db, err
}

// offerQuickUnlock asks for the login password once the agent has been
// unlocked with the passphrase, so that it can be unlocked with that after it
// locks itself.
func (r *runner) offerQuickUnlock() {
	p := r.prompter()
	if !p.tty {
		return
	}
	for range 3 {
		pass, err := p.passphrase("Login password, to unlock with after the agent locks (empty to skip): ")
		if err != nil || len(pass) == 0 {
			break
		}
		err = r.keys.SetUpQuickUnlock(pass)
		if err == nil {
			return
		}
		fmt.Fprintln(r.io.Err, err)
	}
	r.keys.DeclineQuickUnlock()
}

// openAsking unlocks the database with credentials typed now, never with the
// agent's keys. It guards what takes everything at once, which anything able
// to run a command could otherwise do unnoticed.
func (r *runner) openAsking() (*kdbx.DB, error) {
	path, err := r.databasePath()
	if err != nil {
		return nil, err
	}
	creds, err := r.credentials(path, nil)
	if err != nil {
		return nil, err
	}
	defer creds.Wipe()
	return kdbx.Open(path, creds)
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
	return db.Save(kdbx.WithBackupCount(count), kdbx.WithBackupDir(r.env("BACKUP_DIR")))
}

// prompter asks the user for things.
//
// When standard input is a terminal, it prompts and reads passphrases with
// echo off. Otherwise it reads lines without a word, which is what scripts and
// pipes expect. The reader is kept for the whole run, so that a second answer
// already in its buffer is not lost.
type prompter struct {
	// secret, inside the agent, asks the client's terminal for a passphrase.
	secret func(prompt string) ([]byte, error)
	ctx    context.Context
	out    io.Writer
	in     *bufio.Reader
	tty    bool
	file   *os.File
}

func (r *runner) prompter() *prompter {
	if r.prompts == nil {
		p := &prompter{ctx: r.ctx, out: r.io.Err, in: bufio.NewReader(r.io.In)}
		if f, ok := r.io.In.(*os.File); ok {
			if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				p.tty, p.file = true, f
			}
		}
		if r.remote != nil {
			p.tty = r.remote.tty
			p.secret = func(prompt string) ([]byte, error) {
				reply, err := r.remote.call(frame{T: frameSecret, Text: prompt})
				return reply.Data, err
			}
		}
		r.prompts = p
	}
	return r.prompts
}

func (p *prompter) passphrase(prompt string) ([]byte, error) {
	if !p.tty {
		return p.line()
	}
	if p.secret != nil {
		return p.secret(prompt)
	}
	var exitErr *exec.ExitError
	switch err := p.stty("-echo"); {
	case errors.As(err, &exitErr):
		// stty ran and refused: a character device, but not a terminal,
		// such as /dev/null.
		return p.line()
	case err != nil:
		// No stty to ask, as on Windows.
		fmt.Fprint(p.out, prompt+"(what you type will show) ")
	default:
		defer p.stty("echo")
		fmt.Fprint(p.out, prompt)
	}
	pass, err := p.line()
	fmt.Fprintln(p.out)
	return pass, err
}

// stty changes the terminal's settings the way any shell script would, which
// spares this program the terminal control calls of every system it runs on.
func (p *prompter) stty(setting string) error {
	c := exec.Command("stty", setting)
	c.Stdin = p.file
	return c.Run()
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

// line reads one line, giving up when the context is cancelled, as by Ctrl+C,
// which would otherwise be caught and leave the read waiting.
func (p *prompter) line() ([]byte, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := p.in.ReadString('\n')
		done <- result{line, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-p.ctx.Done():
		return nil, errors.New("interrupted")
	}
	if res.err != nil && (res.err != io.EOF || res.line == "") {
		return nil, fmt.Errorf("reading input: %w", res.err)
	}
	return []byte(strings.TrimRight(res.line, "\r\n")), nil
}
