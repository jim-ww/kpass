package kdbx

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Name returns the database's name, which KeePassXC shows in its title bar and
// its unlock dialog.
func (db *DB) Name() string { return db.raw.Content.Meta.DatabaseName }

// SetName changes the database's name.
func (db *DB) SetName(name string) {
	db.raw.Content.Meta.DatabaseName = name
	db.raw.Content.Meta.DatabaseNameChanged = ptr(w.Now())
}

// Description returns the database's description.
func (db *DB) Description() string { return db.raw.Content.Meta.DatabaseDescription }

// SetDescription changes the database's description.
func (db *DB) SetDescription(description string) {
	db.raw.Content.Meta.DatabaseDescription = description
	db.raw.Content.Meta.DatabaseDescriptionChanged = ptr(w.Now())
}

// SetCredentials replaces what unlocks the database.
//
// Nothing is written until the database is saved, and the save verifies that
// the new file decrypts with the new credentials before it replaces the old
// one — which is exactly the moment a mistake here would otherwise be
// unrecoverable.
func (db *DB) SetCredentials(creds Credentials) error {
	if len(creds.Password) == 0 && creds.KeyFile == "" {
		return fmt.Errorf("a database needs a passphrase, a key file, or both")
	}

	composite, err := creds.composite()
	if err != nil {
		return err
	}
	db.keys.composite = composite
	if db.keys.keys != nil {
		db.keys.keys.PutComposite(db.path, composite)
	}
	db.raw.Content.Meta.MasterKeyChanged = ptr(w.Now())
	return nil
}

// SetCipher changes the algorithm the database is encrypted with. It takes
// effect on the next save.
func (db *DB) SetCipher(c Cipher) error {
	id, ok := cipherIDs[c]
	if !ok {
		return fmt.Errorf("unsupported cipher %q; supported ciphers are %v", string(c), Ciphers())
	}
	db.header.cipherID = id
	return nil
}

// SetKDF changes the key derivation function and its cost. Zero values keep the
// defaults for the chosen function.
func (db *DB) SetKDF(kind KDF, iterations, memory uint64, parallelism uint32) error {
	if !db.header.isKDBX4() {
		if kind != KDFAES {
			return fmt.Errorf("KDBX %s supports only the AES key derivation function; upgrade the database to KDBX 4 first", db.Version())
		}
		if iterations > 0 {
			db.header.transformRounds = iterations
		}
		return nil
	}

	if _, ok := kdfUUIDs[kind]; !ok {
		return fmt.Errorf("unsupported key derivation function %q; supported functions are %v", string(kind), KDFs())
	}

	// Cost settings that are not given carry over, so raising the memory of an
	// existing database does not quietly reset its iteration count.
	current := db.header.kdf
	if kind == current.kind {
		if iterations == 0 {
			iterations = current.iterations
		}
		if memory == 0 {
			memory = current.memory
		}
		if parallelism == 0 {
			parallelism = current.parallelism
		}
	}

	db.header.kdf = newKDFParams(kind, iterations, memory, parallelism)
	return nil
}

// Upgrade moves the database to a newer KDBX format version.
//
// Downgrading is not offered: the older format cannot represent everything the
// newer one holds, so it is a way to lose data rather than a setting.
func (db *DB) Upgrade(version string) error {
	target, ok := map[string][2]uint16{
		KDBX31: {3, 1},
		KDBX40: {4, 0},
		KDBX41: {4, 1},
	}[version]
	if !ok {
		return fmt.Errorf("unsupported format version %q; supported versions are %v", version, Versions())
	}

	current := [2]uint16{db.header.major, db.header.minor}
	switch {
	case target == current:
		return nil
	case target[0] < current[0] || (target[0] == current[0] && target[1] < current[1]):
		return fmt.Errorf("cannot move a KDBX %s database back to %s: the older format cannot hold everything the newer one can", db.Version(), version)
	}

	wasKDBX3 := !db.header.isKDBX4()
	db.header.major, db.header.minor = target[0], target[1]

	if wasKDBX3 {
		// KDBX 4 keeps attachments and the protected value key in an inner
		// header, and derives the key with a real KDF rather than repeated AES.
		db.header.kdf = newKDFParams(KDFArgon2d, 0, 0, 0)

		key := make([]byte, 64)
		if _, err := rand.Read(key); err != nil {
			return fmt.Errorf("generating the protected value key: %w", err)
		}
		binaries := db.raw.Content.Meta.Binaries
		db.raw.Content.Meta.Binaries = nil
		db.raw.Content.InnerHeader = &gokeepasslib.InnerHeader{
			InnerRandomStreamID:  innerStreamChaCha20,
			InnerRandomStreamKey: key,
			Binaries:             convertBinariesToKDBX4(binaries),
		}
	}

	db.raw.Header.Signature.MajorVersion = db.header.major
	db.raw.Header.Signature.MinorVersion = db.header.minor
	db.syncBridge()
	return nil
}

// convertBinariesToKDBX4 re-encodes attachments from the base64 form the XML
// carries into the raw form the inner header carries.
func convertBinariesToKDBX4(binaries gokeepasslib.Binaries) gokeepasslib.Binaries {
	out := make(gokeepasslib.Binaries, 0, len(binaries))
	for _, b := range binaries {
		content, err := decodeXMLBinary(&b)
		if err != nil {
			continue
		}
		out = append(out, gokeepasslib.Binary{
			ID:         b.ID,
			Content:    content,
			Compressed: w.NewBoolWrapper(false),
		})
	}
	return out
}

// BenchmarkKDF reports the cost setting that makes unlocking take about as long
// as the target, on this machine.
//
// The point of a slow key derivation is that an attacker guessing passphrases
// pays the same price, so the right setting is the slowest one the owner is
// willing to wait for. It is measured rather than guessed because the same
// number means very different things on different hardware.
func BenchmarkKDF(kind KDF, target time.Duration, memory uint64, parallelism uint32) (uint64, error) {
	if target <= 0 {
		return 0, fmt.Errorf("target time must be positive, got %s", target)
	}

	probe := newKDFParams(kind, 1, memory, parallelism)
	if kind == KDFAES {
		probe.iterations = 100000
	}
	if _, err := rand.Read(probe.salt); err != nil {
		return 0, fmt.Errorf("generating a salt: %w", err)
	}

	composite := make([]byte, 32)
	start := time.Now()
	if _, err := probe.derive(composite); err != nil {
		return 0, err
	}
	elapsed := time.Since(start)

	if elapsed <= 0 {
		elapsed = time.Microsecond
	}
	scaled := float64(probe.iterations) * float64(target) / float64(elapsed)

	switch {
	case scaled < 1:
		return 1, nil
	case scaled > 1<<40:
		return 1 << 40, nil
	default:
		return uint64(scaled), nil
	}
}
