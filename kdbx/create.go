package kdbx

import (
	"fmt"
	"os"
	"slices"
	"uuid"
)

// Generator is the name kpass records in databases it writes, the way KeePassXC
// records its own.
const Generator = "kpass"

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

	doc, err := newDocument(o, h.isKDBX4())
	if err != nil {
		return nil, err
	}
	db := &DB{path: path, keys: &keyring{path: path, composite: composite, keys: cfg.keys}, header: h, doc: doc}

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

// newDocument is the XML of a new, empty database, with the settings KeePassXC
// gives one.
func newDocument(o CreateOptions, kdbx4 bool) (*node, error) {
	doc, err := parseXML([]byte(`<KeePassFile>
	<Meta>
		<Generator>` + Generator + `</Generator>
		<DatabaseName/>
		<DatabaseNameChanged/>
		<DatabaseDescription/>
		<DatabaseDescriptionChanged/>
		<DefaultUserName/>
		<DefaultUserNameChanged/>
		<MaintenanceHistoryDays>365</MaintenanceHistoryDays>
		<Color/>
		<MasterKeyChanged/>
		<MasterKeyChangeRec>-1</MasterKeyChangeRec>
		<MasterKeyChangeForce>-1</MasterKeyChangeForce>
		<MemoryProtection>
			<ProtectTitle>False</ProtectTitle>
			<ProtectUserName>False</ProtectUserName>
			<ProtectPassword>True</ProtectPassword>
			<ProtectURL>False</ProtectURL>
			<ProtectNotes>False</ProtectNotes>
		</MemoryProtection>
		<CustomIcons/>
		<RecycleBinEnabled>True</RecycleBinEnabled>
		<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID>
		<RecycleBinChanged/>
		<EntryTemplatesGroup>AAAAAAAAAAAAAAAAAAAAAA==</EntryTemplatesGroup>
		<EntryTemplatesGroupChanged/>
		<HistoryMaxItems>10</HistoryMaxItems>
		<HistoryMaxSize>6291456</HistoryMaxSize>
		<LastSelectedGroup>AAAAAAAAAAAAAAAAAAAAAA==</LastSelectedGroup>
		<LastTopVisibleGroup>AAAAAAAAAAAAAAAAAAAAAA==</LastTopVisibleGroup>
		<CustomData/>
	</Meta>
	<Root>
		<DeletedObjects/>
	</Root>
</KeePassFile>`))
	if err != nil {
		return nil, err
	}

	stamp := formatTime(now(), kdbx4)
	meta := doc.child("Meta")
	for _, name := range []string{"DatabaseNameChanged", "DatabaseDescriptionChanged", "DefaultUserNameChanged",
		"MasterKeyChanged", "RecycleBinChanged", "EntryTemplatesGroupChanged"} {
		meta.set(name, stamp)
	}
	meta.set("DatabaseName", o.Name)
	meta.set("DatabaseDescription", o.Description)

	rootName := o.Name
	if rootName == "" {
		rootName = DefaultRootGroupName
	}
	doc.child("Root").insert(newGroupNode(rootName, kdbx4), "DeletedObjects")
	return doc, nil
}

// newGroupNode is a new group, as KeePassXC makes one.
func newGroupNode(name string, kdbx4 bool) *node {
	g := newNode("Group", "")
	g.set("UUID", uuidXML(uuid.New()))
	g.set("Name", name)
	g.set("Notes", "")
	g.set("IconID", "48")
	g.children = append(g.children, newTimes(kdbx4))
	g.set("IsExpanded", "True")
	g.set("DefaultAutoTypeSequence", "")
	g.set("EnableAutoType", "null")
	g.set("EnableSearching", "null")
	g.set("LastTopVisibleEntry", uuidXML(uuid.Nil()))
	return g
}

// newEntryNode is a new entry with no fields yet.
func newEntryNode(kdbx4 bool) *node {
	e := newNode("Entry", "")
	e.set("UUID", uuidXML(uuid.New()))
	e.set("IconID", "0")
	e.set("ForegroundColor", "")
	e.set("BackgroundColor", "")
	e.set("OverrideURL", "")
	e.set("Tags", "")
	e.children = append(e.children, newTimes(kdbx4))
	autoType := e.ensure("AutoType")
	autoType.set("Enabled", "True")
	autoType.set("DataTransferObfuscation", "0")
	e.ensure("History")
	return e
}

func newTimes(kdbx4 bool) *node {
	stamp := formatTime(now(), kdbx4)
	t := newNode("Times", "")
	t.set("CreationTime", stamp)
	t.set("LastModificationTime", stamp)
	t.set("LastAccessTime", stamp)
	t.set("ExpiryTime", stamp)
	t.set("Expires", "False")
	t.set("UsageCount", "0")
	t.set("LocationChanged", stamp)
	return t
}
