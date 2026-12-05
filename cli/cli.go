// Package cli is kpass's command line: a handful of commands in the manner of
// pass, configured through the environment.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// IO is where a run reads and writes.
type IO struct {
	In       io.Reader
	Out, Err io.Writer
}

// command is one subcommand. Its flags come before its arguments, as with any
// program using the standard flag package.
type command struct {
	name    string
	args    string // usage after the name, e.g. "[-c] <entry> [field]"
	summary string
	run     func(r *runner, args []string) error
	// local commands run here even with an agent running, since they do
	// not open the database or they manage the agent itself.
	local bool
}

// commands is the whole interface, in the order help lists it. It is filled
// in by init, since the commands themselves refer back to it.
var commands []*command

func init() {
	commands = []*command{
		lsCmd, showCmd, findCmd,
		addCmd, editCmd, generateCmd, rmCmd, mvCmd, cpCmd,
		attachCmd, historyCmd, trashCmd,
		initCmd, dbCmd,
		agentCmd, lockCmd, browserCmd,
		exportCmd, importCmd, mergeCmd,
		helpCmd, clearClipboardCmd, proxyCmd,
	}
}

func lookup(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
	}
	return nil
}

// runner carries one invocation: where it reads and writes, its environment,
// and the database it was pointed at.
type runner struct {
	ctx    context.Context
	cmd    *command
	io     IO
	getenv func(string) string
	dbFlag string
	// cwd is where relative paths start, when that is not this process's
	// working directory: inside the agent, it is the client's.
	cwd string
	// keys and remote are set inside the agent: its keys, and the client the
	// command came from.
	keys   keyAgent
	remote *remote

	prompts *prompter
}

// Run executes kpass with args, not including the program name.
//
// With no command it lists the database; a first argument that is not a
// command is the entry to show. getenv is os.Getenv outside tests.
func Run(ctx context.Context, args []string, stdio IO, getenv func(string) string) error {
	r := &runner{ctx: ctx, io: stdio, getenv: getenv}
	return r.run(args, true)
}

// run executes a command line, in the agent when one is running and
// mayForward allows it.
func (r *runner) run(args []string, mayForward bool) error {
	line := args
	stdio := r.io
	global := flag.NewFlagSet("kpass", flag.ContinueOnError)
	global.SetOutput(stdio.Err)
	global.StringVar(&r.dbFlag, "d", "", "database to use instead of $KPASS_DATABASE")
	global.Usage = func() { r.usage(stdio.Err) }
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	args = global.Args()

	c, rest := lsCmd, args
	switch {
	case len(args) == 0:
	case lookup(args[0]) != nil:
		c, rest = lookup(args[0]), args[1:]
	default:
		c = showCmd
	}

	if mayForward && !c.local {
		if client := r.agent(); client != nil {
			defer client.Close()
			return r.forward(client, line)
		}
	}

	r.cmd = c
	err := c.run(r, rest)
	if errors.Is(err, errHelp) {
		return nil
	}
	return err
}

func (r *runner) usage(w io.Writer) {
	fmt.Fprint(w, `usage: kpass [-d database] [command] [options] [arguments]

With no command, kpass lists the database. A first argument that is not a
command is an entry to show. Options go before arguments.

Commands:
`)
	width := 0
	for _, c := range commands {
		if c.summary != "" {
			width = max(width, len(c.name))
		}
	}
	for _, c := range commands {
		if c.summary != "" {
			fmt.Fprintf(w, "  %-*s  %s\n", width, c.name, c.summary)
		}
	}
	fmt.Fprint(w, "\nkpass <command> -h shows a command's options.\n")
	fmt.Fprint(w, `
Environment:
  KPASS_DATABASE          the database file
  KPASS_KEYFILE           key file protecting it
  KPASS_NO_PASSWORD       set when the key file is the only credential
  KPASS_CLIP_TIME         seconds before a copied value is cleared (45)
  KPASS_GENERATED_LENGTH  length of generated passwords (24)
  KPASS_BACKUPS           previous versions kept beside the database (10)
  KPASS_BACKUP_DIR        where to keep them instead
  KPASS_AGENT_SOCKET      the agent's socket, if not the default
  KPASS_AGENT_TIMEOUT     idle time before the agent locks (15m)
  KPASS_NOTIFY            set to have the agent notify each use of the keys
  KPASS_BROWSER_SOCKET    the browser integration's socket, if not the default
  KPASS_ASKPASS           program the agent asks with, like SSH_ASKPASS: to unlock
                          for the browser and before letting a new browser in
  EDITOR                  what edit opens
`)
}

// flags returns a flag set for the running command that prints its usage on
// -h.
func (r *runner) flags() *flag.FlagSet {
	c := r.cmd
	fs := flag.NewFlagSet(c.name, flag.ContinueOnError)
	fs.SetOutput(r.io.Err)
	fs.Usage = func() {
		fmt.Fprintf(r.io.Err, "usage: kpass %s %s\n", c.name, c.args)
		if c.summary != "" {
			fmt.Fprintf(r.io.Err, "\n%s.\n", c.summary)
		}
		hasFlags := false
		fs.VisitAll(func(*flag.Flag) { hasFlags = true })
		if hasFlags {
			fmt.Fprintln(r.io.Err)
			fs.PrintDefaults()
		}
	}
	return fs
}

// errHelp ends a command quietly after -h printed its usage.
var errHelp = errors.New("help shown")

// parse parses a command's flags and checks it got between min and max
// positional arguments; max < 0 means no limit.
func (r *runner) parse(fs *flag.FlagSet, args []string, min, max int) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, errHelp
		}
		return nil, err
	}
	rest := fs.Args()
	if len(rest) < min || (max >= 0 && len(rest) > max) {
		fs.Usage()
		return nil, errors.New("wrong number of arguments")
	}
	// The standard flag package stops at the first argument; an option after
	// it would otherwise be taken for an entry name.
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && len(a) > 1 && fs.Lookup(strings.TrimLeft(a, "-")) != nil {
			return nil, fmt.Errorf("%s has to come before the arguments", a)
		}
	}
	return rest, nil
}

// Settings, all from the environment.

func (r *runner) env(name string) string { return r.getenv("KPASS_" + name) }

func (r *runner) envInt(name string, fallback int) (int, error) {
	s := r.env(name)
	if s == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("KPASS_%s: %q is not a number", name, s)
	}
	return n, nil
}

// envDuration reads a duration, taking a bare number as seconds.
func (r *runner) envDuration(name string, fallback time.Duration) (time.Duration, error) {
	s := r.env(name)
	if s == "" {
		return fallback, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("KPASS_%s: %q is not a duration", name, s)
	}
	return d, nil
}

func (r *runner) envBool(name string) bool {
	s := r.env(name)
	return s != "" && s != "0" && !strings.EqualFold(s, "false")
}

// abs makes a path the user gave absolute, from the directory they gave it in.
func (r *runner) abs(path string) (string, error) {
	if r.cwd != "" && path != "~" && !strings.HasPrefix(path, "~/") && !filepath.IsAbs(path) {
		path = filepath.Join(r.cwd, path)
	}
	return absolutePath(path)
}

// absolutePath expands a leading ~ and makes path absolute. The agent keys
// databases by path, so the same file reached two ways has to get one name.
func absolutePath(path string) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expanding %s: %w", path, err)
		}
		path = filepath.Join(home, path[1:])
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", path, err)
	}
	return abs, nil
}

var helpCmd = &command{
	local: true,
	name:  "help",
	run: func(r *runner, args []string) error {
		r.usage(r.io.Out)
		return nil
	},
}
