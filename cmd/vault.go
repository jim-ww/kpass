package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"time"

	"github.com/jim/kpgo/agent"
	"github.com/jim/kpgo/autotype"
	"github.com/jim/kpgo/browser"
	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/viper"
)

// agentVault gives the browser integration access to the database, using the
// keys the agent already holds.
//
// The database is opened afresh for each request rather than kept open, so a
// change made by another kpgo command, or by KeePassXC, is seen immediately.
// That costs a decrypt, not a key derivation, because the agent remembers the
// derived key.
type agentVault struct {
	path    string
	keyFile string
	server  *agent.Server
	save    []kdbx.SaveOption
	logger  *slog.Logger
}

func (v *agentVault) Database() (*kdbx.DB, error) {
	if _, held := v.server.Composite(v.path); !held {
		return nil, browser.ErrLocked
	}
	return kdbx.Open(v.path, kdbx.Credentials{KeyFile: v.keyFile}, kdbx.WithKeyStore(v.server), kdbx.WithFidelityCache(v.server))
}

func (v *agentVault) Save(db *kdbx.DB) error {
	return db.Save(v.save...)
}

func (v *agentVault) Lock() error {
	v.server.Lock()
	return nil
}

// commandApprover asks an external program whether a browser request is
// allowed, so a confirmation can be shown however the user prefers.
//
// The command is run with the details in its environment and approves by
// exiting zero. Anything that can prompt works: a notification with buttons, a
// rofi menu, a plain "read" in a terminal.
type commandApprover struct {
	command string
	timeout time.Duration
	logger  *slog.Logger
}

func (a commandApprover) Associate(id string) bool {
	return a.ask("associate", id, "")
}

func (a commandApprover) Access(id, url string) bool {
	return a.ask("access", id, url)
}

func (a commandApprover) ask(kind, id, url string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), a.wait())
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", a.command)
	cmd.Env = append(os.Environ(),
		"KPGO_REQUEST="+kind,
		"KPGO_BROWSER="+id,
		"KPGO_URL="+url,
	)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		a.logger.Info("browser request denied", "request", kind, "browser", id, "url", url, "err", err)
		return false
	}
	return true
}

func (a commandApprover) wait() time.Duration {
	if a.timeout <= 0 {
		return time.Minute
	}
	return a.timeout
}

// browserServer builds the browser integration for an agent, or nil if it is
// not switched on.
func browserServer(v *viper.Viper, server *agent.Server, logger *slog.Logger) (*browser.Server, error) {
	if !v.GetBool(key(prefixBrowser, "enabled")) {
		return nil, nil
	}

	configured := v.GetString(keyDatabase)
	if configured == "" {
		return nil, fmt.Errorf("browser integration needs a database: set it with --database, KPGO_DATABASE, or in the configuration file")
	}
	path, err := absolutePath(configured)
	if err != nil {
		return nil, err
	}

	keyFile := v.GetString(keyKeyFile)
	if keyFile != "" {
		if keyFile, err = absolutePath(keyFile); err != nil {
			return nil, err
		}
	}

	vault := &agentVault{
		path:    path,
		keyFile: keyFile,
		server:  server,
		save: []kdbx.SaveOption{
			kdbx.WithBackupCount(v.GetInt(keyBackupCount)),
			kdbx.WithBackupDir(v.GetString(keyBackupDir)),
		},
		logger: logger,
	}

	var approver browser.Approver
	if command := v.GetString(key(prefixBrowser, "approve-command")); command != "" {
		approver = commandApprover{
			command: command,
			timeout: v.GetDuration(key(prefixBrowser, "approve-timeout")),
			logger:  logger,
		}
	}

	return &browser.Server{
		Socket:   v.GetString(key(prefixBrowser, "socket")),
		Vault:    vault,
		Approver: approver,
		Logger:   logger,
		AutoType: autoTypeFunc(v.GetString(key(prefixAutotype, "sequence"))),
	}, nil
}

// autoTypeFunc types an entry into the focused window, for the browser
// extension's auto-type request.
//
// The typing tool is looked for when the request arrives rather than when the
// agent starts, so plugging in a session that has one does not need a restart.
func autoTypeFunc(sequence string) func(*kdbx.Entry) error {
	if sequence == "" {
		sequence = autotype.DefaultSequence
	}

	return func(entry *kdbx.Entry) error {
		own := sequence
		if field := entry.Field(autotype.SequenceField); field != "" {
			own = field
		}

		values := autotype.Values{
			Username: entry.Username(),
			Password: entry.Password(),
			URL:      entry.URL(),
			Title:    entry.Title(),
			Notes:    entry.Notes(),
			Fields: func(name string) (string, bool) {
				if !entry.HasField(name) {
					return "", false
				}
				return entry.Field(name), true
			},
		}
		if config, err := entry.TOTP(); err == nil {
			if code, err := config.Generate(time.Now()); err == nil {
				values.TOTP = code
			}
		}

		steps, err := autotype.Parse(own, values)
		if err != nil {
			return err
		}
		typer, err := autotype.Find()
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return typer.Type(ctx, steps, 25*time.Millisecond)
	}
}
