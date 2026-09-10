package kdbx

import (
	"crypto/rand"
	"fmt"
	"os"
	"slices"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Generator is the name kpgo records in databases it writes, the way KeePassXC
// records its own.
const Generator = "kpgo"

// DefaultRootGroupName is what the top level group is called in a new database.
const DefaultRootGroupName = "Root"

// Supported format versions.
const (
	KDBX31 = "3.1"
	KDBX40 = "4.0"
	KDBX41 = "4.1"
)

// Versions lists the format versions a database can be created in.
func Versions() []string { return []string{KDBX31, KDBX40, KDBX41} }

// CreateOptions describes a new database.
type CreateOptions struct {
	Name        string
	Description string

	Version string // defaults to KDBX41
	Cipher  Cipher // defaults to CipherAES256
	KDF     KDF    // defaults to KDFArgon2d, as KeePassXC does

	// Cost settings. Zero means the default for the chosen function.
	Iterations  uint64
	Memory      uint64
	Parallelism uint32

	// Compress stores the database gzipped, which is what every KeePass client
	// does and what keeps a database of any size manageable.
	Compress bool
}

// Create writes a new, empty database.
//
// The file is never created over an existing one: a database is not something
// to replace by accident.
func Create(path string, creds Credentials, o CreateOptions, opts ...OpenOption) (*DB, error) {
	var cfg openConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	if len(creds.Password) == 0 && creds.KeyFile == "" {
		return nil, fmt.Errorf("a database needs a passphrase, a key file, or both")
	}

	h, err := newHeader(o)
	if err != nil {
		return nil, err
	}
	composite, err := creds.composite()
	if err != nil {
		return nil, err
	}

	raw := &gokeepasslib.Database{
		Options: gokeepasslib.NewOptions(),
		Header:  bridgeHeader(h),
		Hashes:  &gokeepasslib.DBHashes{},
		Content: newContent(o),
	}
	if h.isKDBX4() {
		key := make([]byte, 64)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generating the protected value key: %w", err)
		}
		raw.Content.InnerHeader = &gokeepasslib.InnerHeader{
			InnerRandomStreamID:  innerStreamChaCha20,
			InnerRandomStreamKey: key,
		}
		raw.Header.FileHeaders.InnerRandomStreamID = innerStreamChaCha20
		raw.Header.FileHeaders.ProtectedStreamKey = key
	}

	db := &DB{path: path, keys: &keyring{path: path, composite: composite, keys: cfg.keys}, raw: raw, header: h}

	enc, err := db.encode()
	if err != nil {
		return nil, err
	}
	if err := db.verify(enc); err != nil {
		return nil, err
	}
	if err := writeFileSync(path, enc.bytes, 0o600); err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("%s already exists", path)
		}
		return nil, fmt.Errorf("writing %s: %w", path, err)
	}

	// Reopening is the honest way to hand back a database: it proves the file
	// on disk is readable with the credentials just used, and leaves the caller
	// with the same state any other open would give.
	return Open(path, creds, opts...)
}

func newHeader(o CreateOptions) (*header, error) {
	version := o.Version
	if version == "" {
		version = KDBX41
	}
	h := &header{}
	switch version {
	case KDBX31:
		h.major, h.minor = 3, 1
	case KDBX40:
		h.major, h.minor = 4, 0
	case KDBX41:
		h.major, h.minor = 4, 1
	default:
		return nil, fmt.Errorf("unsupported format version %q; supported versions are %v", version, Versions())
	}

	cipherName := o.Cipher
	if cipherName == "" {
		cipherName = CipherAES256
	}
	id, ok := cipherIDs[cipherName]
	if !ok {
		return nil, fmt.Errorf("unsupported cipher %q; supported ciphers are %v", string(cipherName), Ciphers())
	}
	h.cipherID = slices.Clone(id)

	h.compression = compressionNone
	if o.Compress {
		h.compression = compressionGzip
	}

	if h.isKDBX4() {
		kind := o.KDF
		if kind == "" {
			kind = KDFArgon2d
		}
		if _, ok := kdfUUIDs[kind]; !ok {
			return nil, fmt.Errorf("unsupported key derivation function %q; supported functions are %v", string(kind), KDFs())
		}
		h.kdf = newKDFParams(kind, o.Iterations, o.Memory, o.Parallelism)
	} else {
		if o.KDF != "" && o.KDF != KDFAES {
			return nil, fmt.Errorf("KDBX 3.1 supports only the AES key derivation function, not %q", string(o.KDF))
		}
		h.transformRounds = o.Iterations
		if h.transformRounds == 0 {
			h.transformRounds = DefaultAESRounds
		}
		h.innerStreamID = innerStreamSalsa20
	}

	// reseed fills in the master seed, the initialisation vector and the salts.
	if err := h.reseed(); err != nil {
		return nil, err
	}
	return h, nil
}

func newContent(o CreateOptions) *gokeepasslib.DBContent {
	now := w.Now()

	rootName := o.Name
	if rootName == "" {
		rootName = DefaultRootGroupName
	}
	root := gokeepasslib.NewGroup()
	root.Name = rootName

	return &gokeepasslib.DBContent{
		Meta: &gokeepasslib.MetaData{
			Generator:                  Generator,
			SettingsChanged:            &now,
			DatabaseName:               o.Name,
			DatabaseNameChanged:        &now,
			DatabaseDescription:        o.Description,
			DatabaseDescriptionChanged: &now,
			DefaultUserNameChanged:     &now,
			MasterKeyChanged:           &now,
			MaintenanceHistoryDays:     365,
			MasterKeyChangeRec:         -1,
			MasterKeyChangeForce:       -1,
			MemoryProtection: gokeepasslib.MemProtection{
				ProtectPassword: w.NewBoolWrapper(true),
			},
			RecycleBinEnabled:          w.NewBoolWrapper(true),
			RecycleBinChanged:          &now,
			EntryTemplatesGroupChanged: &now,
			HistoryMaxItems:            defaultHistoryMaxItems,
			HistoryMaxSize:             6 * 1024 * 1024,
		},
		Root: &gokeepasslib.RootData{Groups: []gokeepasslib.Group{root}},
	}
}
