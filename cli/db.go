package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jim/kpass/kdbx"
	"github.com/jim/kpass/secrets"
)

// format holds the flags that say how a database is encrypted, shared by init
// and db.
type format struct {
	cipher, kdf          string
	iterations           uint64
	memoryMiB            uint64
	parallelism          uint
	unlockTime           time.Duration
	version, name, about string
}

func (f *format) register(fs *flag.FlagSet, forInit bool) {
	fs.StringVar(&f.cipher, "cipher", "", fmt.Sprintf("encryption: %s", joinNames(kdbx.Ciphers())))
	fs.StringVar(&f.kdf, "kdf", "", fmt.Sprintf("key derivation: %s", joinNames(kdbx.KDFs())))
	fs.Uint64Var(&f.iterations, "iterations", 0, "key derivation iterations (rounds for aes)")
	fs.Uint64Var(&f.memoryMiB, "memory", 0, "Argon2 memory in MiB")
	fs.UintVar(&f.parallelism, "parallelism", 0, "Argon2 threads")
	fs.DurationVar(&f.unlockTime, "time", 0, "pick the iterations so unlocking takes about this long, e.g. 1s")
	fs.StringVar(&f.name, "name", "", "the database's name")
	fs.StringVar(&f.about, "description", "", "the database's description")
	if forInit {
		fs.StringVar(&f.version, "version", "", fmt.Sprintf("KDBX version: %s (4.1)", strings.Join(kdbx.Versions(), ", ")))
	} else {
		fs.StringVar(&f.version, "upgrade", "", fmt.Sprintf("move to a newer KDBX version: %s", strings.Join(kdbx.Versions(), ", ")))
	}
}

func joinNames[T ~string](names []T) string {
	s := make([]string, len(names))
	for i, n := range names {
		s[i] = string(n)
	}
	return strings.Join(s, ", ")
}

// cost resolves the key derivation cost, measuring this machine when an
// unlock time was asked for.
func (f *format) cost(r *runner, kdf kdbx.KDF) (iterations, memory uint64, err error) {
	memory = f.memoryMiB * 1024 * 1024
	if f.unlockTime <= 0 {
		return f.iterations, memory, nil
	}
	if f.iterations > 0 {
		return 0, 0, errors.New("-iterations and -time set the same thing; give one")
	}
	if kdf == "" {
		kdf = kdbx.KDFArgon2d
	}
	fmt.Fprintln(r.io.Err, "Measuring key derivation on this machine...")
	iterations, err = kdbx.BenchmarkKDF(kdf, f.unlockTime, memory, uint32(f.parallelism))
	return iterations, memory, err
}

// keyFile resolves a key file flag, generating the file if it does not exist.
func (r *runner) keyFile(path string) (string, error) {
	abs, err := r.abs(path)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(abs); errors.Is(err, os.ErrNotExist) {
		if err := kdbx.GenerateKeyFile(abs); err != nil {
			return "", err
		}
		fmt.Fprintf(r.io.Err, "Generated the key file %s. Keep a copy: without it the database cannot be opened.\n", abs)
	}
	return abs, nil
}

var initCmd = &command{
	local:   true,
	name:    "init",
	args:    "[options] <file>",
	summary: "Create a new database",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		var f format
		f.register(fs, true)
		keyFile := fs.String("keyfile", "", "require this key file too, generating it if it does not exist")
		noPassword := fs.Bool("no-password", false, "no passphrase: the key file alone opens it")
		args, err := r.parse(fs, args, 1, 1)
		if err != nil {
			return err
		}

		var creds kdbx.Credentials
		if *keyFile != "" {
			if creds.KeyFile, err = r.keyFile(*keyFile); err != nil {
				return err
			}
		}
		if *noPassword && creds.KeyFile == "" {
			return errors.New("-no-password needs -keyfile, or nothing would open the database")
		}
		if !*noPassword {
			pass, err := r.prompter().newPassphrase(fmt.Sprintf("Passphrase for %s: ", args[0]))
			if err != nil {
				return err
			}
			creds.Password = pass
		}
		defer creds.Wipe()

		iterations, memory, err := f.cost(r, kdbx.KDF(f.kdf))
		if err != nil {
			return err
		}
		db, err := kdbx.Create(args[0], creds, kdbx.CreateOptions{
			Name:        f.name,
			Description: f.about,
			Version:     f.version,
			Cipher:      kdbx.Cipher(f.cipher),
			KDF:         kdbx.KDF(f.kdf),
			Iterations:  iterations,
			Memory:      memory,
			Parallelism: uint32(f.parallelism),
			Compress:    true,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Created %s (KDBX %s). Point kpass at it with:\n    export KPASS_DATABASE=%s\n", db.Path(), db.Version(), db.Path())
		if creds.KeyFile != "" {
			fmt.Fprintf(r.io.Err, "    export KPASS_KEYFILE=%s\n", creds.KeyFile)
		}
		return nil
	},
}

var dbCmd = &command{
	name:    "db",
	args:    "[options]",
	summary: "Show or change the database's credentials and encryption",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		var f format
		f.register(fs, false)
		passwd := fs.Bool("passwd", false, "set a new passphrase")
		noPassword := fs.Bool("no-password", false, "remove the passphrase, leaving the key file")
		keyFile := fs.String("keyfile", "", "require this key file, generating it if it does not exist")
		noKeyFile := fs.Bool("no-keyfile", false, "stop requiring a key file")
		exposeGroup := fs.String("secret-service", "", "offer the entries under this group to Secret Service clients (\"/\" for all)")
		noSecretService := fs.Bool("no-secret-service", false, "offer nothing to Secret Service clients")
		if _, err := r.parse(fs, args, 0, 0); err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		set := map[string]bool{}
		fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
		if len(set) == 0 {
			r.describe(db)
			return nil
		}

		if f.version != "" {
			if err := db.Upgrade(f.version); err != nil {
				return err
			}
		}
		if f.cipher != "" {
			if err := db.SetCipher(kdbx.Cipher(f.cipher)); err != nil {
				return err
			}
		}
		if set["kdf"] || set["iterations"] || set["memory"] || set["parallelism"] || set["time"] {
			kdf := kdbx.KDF(f.kdf)
			if kdf == "" {
				kdf, _ = db.KDF()
			}
			iterations, memory, err := f.cost(r, kdf)
			if err != nil {
				return err
			}
			if err := db.SetKDF(kdf, iterations, memory, uint32(f.parallelism)); err != nil {
				return err
			}
		}
		if set["name"] {
			db.SetName(f.name)
		}
		if set["description"] {
			db.SetDescription(f.about)
		}
		if set["secret-service"] {
			g, err := db.Group(strings.Trim(*exposeGroup, "/"))
			if err != nil {
				return err
			}
			secrets.SetExposedGroup(db, g)
		}
		if *noSecretService {
			db.RemoveCustomData("FDO_SECRETS_EXPOSED_GROUP")
		}

		if *passwd || *noPassword || *keyFile != "" || *noKeyFile {
			creds, err := r.newCredentials(*passwd, *noPassword, *keyFile, *noKeyFile)
			if err != nil {
				return err
			}
			defer creds.Wipe()
			if err := db.SetCredentials(creds); err != nil {
				return err
			}
		}

		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Updated %s\n", db.Path())
		if *keyFile != "" || *noKeyFile || *noPassword {
			fmt.Fprintln(r.io.Err, "Remember to change KPASS_KEYFILE and KPASS_NO_PASSWORD to match.")
		}
		return nil
	},
}

// newCredentials works out what will unlock the database after a change,
// starting from what unlocks it now.
func (r *runner) newCredentials(passwd, noPassword bool, keyFile string, noKeyFile bool) (kdbx.Credentials, error) {
	var creds kdbx.Credentials
	if passwd && noPassword {
		return creds, errors.New("-passwd and -no-password contradict each other")
	}
	if keyFile != "" && noKeyFile {
		return creds, errors.New("-keyfile and -no-keyfile contradict each other")
	}

	creds.KeyFile = r.env("KEYFILE")
	if creds.KeyFile != "" {
		abs, err := r.abs(creds.KeyFile)
		if err != nil {
			return creds, err
		}
		creds.KeyFile = abs
	}
	if noKeyFile {
		creds.KeyFile = ""
	}
	if keyFile != "" {
		abs, err := r.keyFile(keyFile)
		if err != nil {
			return creds, err
		}
		creds.KeyFile = abs
	}

	switch {
	case noPassword:
		if creds.KeyFile == "" {
			return creds, errors.New("without a passphrase or a key file nothing would open the database")
		}
	case passwd:
		pass, err := r.prompter().newPassphrase("New passphrase: ")
		if err != nil {
			return creds, err
		}
		creds.Password = pass
	case !r.envBool("NO_PASSWORD"):
		// The passphrase stays, so it is asked for again rather than reused:
		// that way a typo made when opening cannot become the new one.
		pass, err := r.prompter().passphrase("Current passphrase, to keep: ")
		if err != nil {
			return creds, err
		}
		creds.Password = pass
	}
	if len(creds.Password) == 0 && creds.KeyFile == "" {
		return creds, errors.New("without a passphrase or a key file nothing would open the database")
	}
	return creds, nil
}

func (r *runner) describe(db *kdbx.DB) {
	w := r.io.Out
	kdf, cost := db.KDF()
	fmt.Fprintf(w, "file: %s\n", db.Path())
	fmt.Fprintf(w, "format: KDBX %s\n", db.Version())
	fmt.Fprintf(w, "cipher: %s\n", db.Cipher())
	fmt.Fprintf(w, "kdf: %s (%s)\n", kdf, cost)
	if name := db.Name(); name != "" {
		fmt.Fprintf(w, "name: %s\n", name)
	}
	if about := db.Description(); about != "" {
		fmt.Fprintf(w, "description: %s\n", about)
	}
	if g, ok := secrets.ExposedGroup(db); ok {
		fmt.Fprintf(w, "secret service: /%s\n", g.Path())
	}
	entries, groups := 0, 0
	if root, err := db.Root(); err == nil {
		entries, groups = root.Count()
	}
	fmt.Fprintf(w, "entries: %d\ngroups: %d\n", entries, groups)
}
