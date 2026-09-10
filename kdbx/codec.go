package kdbx

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"slices"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// xmlDeclaration is the prologue KeePass writes before the database XML.
var xmlDeclaration = []byte(`<?xml version="1.0" encoding="utf-8" standalone="yes"?>` + "\n")

// Inner header field identifiers, used by KDBX 4 to carry the protected value
// stream key and the attachments.
const (
	innerHeaderEnd    byte = 0x00
	innerHeaderStream byte = 0x01
	innerHeaderKey    byte = 0x02
	innerHeaderBinary byte = 0x03
)

// decodeFile decrypts a KDBX file into the in-memory model.
//
// This is kpgo's own implementation rather than the one that comes with
// gokeepasslib, which supports only the Argon2d variant of the key derivation
// function and so cannot open a database KeePassXC created with Argon2id.
func decodeFile(data []byte, k *keyring) (*gokeepasslib.Database, *header, error) {
	h, headerLen, err := readHeader(data)
	if err != nil {
		return nil, nil, err
	}

	body := data[headerLen:]
	var payload []byte

	if h.isKDBX4() {
		derived, err := k.derive(h)
		if err != nil {
			return nil, nil, err
		}

		r := &reader{data: body}
		storedHash, err := r.take(sha256.Size)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the header hash: %w", err)
		}
		if sum := sha256.Sum256(h.raw); !bytes.Equal(storedHash, sum[:]) {
			return nil, nil, fmt.Errorf("the file header is damaged: it does not match its own hash")
		}

		storedMAC, err := r.take(sha256.Size)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the header authentication code: %w", err)
		}
		base := hmacBaseKey(h.masterSeed, derived)
		if !hmac.Equal(storedMAC, headerHMAC(base, h.raw)) {
			return nil, nil, ErrWrongCredentials
		}

		blocks, err := joinHMACBlocks(base, body[r.pos:])
		if err != nil {
			return nil, nil, err
		}
		if payload, err = decryptPayload(h, masterKey(h.masterSeed, derived), blocks); err != nil {
			return nil, nil, err
		}
	} else {
		derived, err := k.derive(h)
		if err != nil {
			return nil, nil, err
		}
		decrypted, err := decryptPayload(h, masterKey(h.masterSeed, derived), body)
		if err != nil {
			// A wrong key turns the payload into noise, and noise almost never
			// carries valid padding.
			return nil, nil, ErrWrongCredentials
		}
		if !bytes.HasPrefix(decrypted, h.streamStartBytes) {
			return nil, nil, ErrWrongCredentials
		}
		if payload, err = joinHashedBlocks(decrypted[len(h.streamStartBytes):]); err != nil {
			return nil, nil, err
		}
	}

	if h.compression == compressionGzip {
		if payload, err = gunzip(payload); err != nil {
			return nil, nil, err
		}
	}

	raw := &gokeepasslib.Database{
		Options: gokeepasslib.NewOptions(),
		Header:  bridgeHeader(h),
		Hashes:  &gokeepasslib.DBHashes{},
		Content: &gokeepasslib.DBContent{},
	}

	rest := payload
	if h.isKDBX4() {
		inner, consumed, err := readInnerHeader(payload)
		if err != nil {
			return nil, nil, err
		}
		raw.Content.InnerHeader = inner
		raw.Header.FileHeaders.InnerRandomStreamID = inner.InnerRandomStreamID
		raw.Header.FileHeaders.ProtectedStreamKey = inner.InnerRandomStreamKey
		rest = payload[consumed:]
	}

	raw.Content.RawData = payload
	if err := xml.Unmarshal(rest, raw.Content); err != nil {
		return nil, nil, fmt.Errorf("parsing the database XML: %w", err)
	}
	return raw, h, nil
}

// encodeFile renders the in-memory model back into a KDBX file.
//
// The caller is responsible for having locked the protected values first: the
// order they are locked in has to match the order they appear in the XML, and
// that is the caller's business because it also has to be able to unlock them
// again afterwards.
func encodeFile(raw *gokeepasslib.Database, h *header, k *keyring) ([]byte, []byte, error) {
	derived, err := k.derive(h)
	if err != nil {
		return nil, nil, err
	}
	if h.isKDBX4() {
		raw.Content.Meta.HeaderHash = ""
	}

	rawHeader := h.marshal()
	if !h.isKDBX4() {
		sum := sha256.Sum256(rawHeader)
		raw.Content.Meta.HeaderHash = base64.StdEncoding.EncodeToString(sum[:])
	}

	content, err := contentXML(raw)
	if err != nil {
		return nil, nil, err
	}
	payload := slices.Concat(xmlDeclaration, content)

	if h.isKDBX4() {
		ensureInnerHeader(raw)
		payload = append(writeInnerHeader(raw.Content.InnerHeader), payload...)
	}
	if h.compression == compressionGzip {
		if payload, err = gzipBytes(payload); err != nil {
			return nil, nil, err
		}
	}

	out := slices.Clone(rawHeader)
	if h.isKDBX4() {
		sum := sha256.Sum256(rawHeader)
		base := hmacBaseKey(h.masterSeed, derived)

		out = append(out, sum[:]...)
		out = append(out, headerHMAC(base, rawHeader)...)

		encrypted, err := encryptPayload(h, masterKey(h.masterSeed, derived), payload)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, splitHMACBlocks(base, encrypted)...)
	} else {
		blocks := slices.Concat(h.streamStartBytes, splitHashedBlocks(payload))
		encrypted, err := encryptPayload(h, masterKey(h.masterSeed, derived), blocks)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, encrypted...)
	}

	return out, content, nil
}

// bridgeHeader fills in the header structure gokeepasslib's content model
// consults, so that its protected value handling and binary storage keep
// working against a file this package decoded itself.
func bridgeHeader(h *header) *gokeepasslib.DBHeader {
	fileHeaders := &gokeepasslib.FileHeaders{
		CipherID:            h.cipherID,
		CompressionFlags:    h.compression,
		MasterSeed:          h.masterSeed,
		TransformSeed:       h.transformSeed,
		TransformRounds:     h.transformRounds,
		EncryptionIV:        h.encryptionIV,
		ProtectedStreamKey:  h.protectedStreamKey,
		StreamStartBytes:    h.streamStartBytes,
		InnerRandomStreamID: h.innerStreamID,
	}

	return &gokeepasslib.DBHeader{
		Signature: &gokeepasslib.Signature{
			BaseSignature:      [4]byte(signature1),
			SecondarySignature: [4]byte(signature2),
			MinorVersion:       h.minor,
			MajorVersion:       h.major,
		},
		FileHeaders: fileHeaders,
	}
}

// ensureInnerHeader makes sure a KDBX 4 database has the inner header its
// attachments and protected values live in.
func ensureInnerHeader(raw *gokeepasslib.Database) {
	if raw.Content.InnerHeader == nil {
		raw.Content.InnerHeader = &gokeepasslib.InnerHeader{
			InnerRandomStreamID:  raw.Header.FileHeaders.InnerRandomStreamID,
			InnerRandomStreamKey: raw.Header.FileHeaders.ProtectedStreamKey,
		}
	}
}

func readInnerHeader(payload []byte) (*gokeepasslib.InnerHeader, int, error) {
	inner := &gokeepasslib.InnerHeader{}
	r := &reader{data: payload}

	for {
		id, err := r.byte()
		if err != nil {
			return nil, 0, fmt.Errorf("reading the inner header: %w", err)
		}
		size, err := r.uint32()
		if err != nil {
			return nil, 0, fmt.Errorf("reading the inner header: %w", err)
		}
		value, err := r.take(int(size))
		if err != nil {
			return nil, 0, fmt.Errorf("reading inner header field %d: %w", id, err)
		}

		switch id {
		case innerHeaderEnd:
			if inner.InnerRandomStreamID != innerStreamSalsa20 && inner.InnerRandomStreamID != innerStreamChaCha20 {
				return nil, 0, fmt.Errorf("unsupported inner stream %d", inner.InnerRandomStreamID)
			}
			return inner, r.pos, nil
		case innerHeaderStream:
			if len(value) != 4 {
				return nil, 0, fmt.Errorf("inner stream id is %d bytes, want 4", len(value))
			}
			inner.InnerRandomStreamID = binary.LittleEndian.Uint32(value)
		case innerHeaderKey:
			inner.InnerRandomStreamKey = slices.Clone(value)
		case innerHeaderBinary:
			if len(value) == 0 {
				return nil, 0, fmt.Errorf("an attachment has no protection flag")
			}
			inner.Binaries = append(inner.Binaries, gokeepasslib.Binary{
				ID:               len(inner.Binaries),
				MemoryProtection: value[0],
				Content:          slices.Clone(value[1:]),
			})
		default:
			return nil, 0, fmt.Errorf("unknown inner header field %d", id)
		}
	}
}

func writeInnerHeader(inner *gokeepasslib.InnerHeader) []byte {
	field := func(out []byte, id byte, value []byte) []byte {
		out = append(out, id)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(value)))
		return append(out, value...)
	}

	var out []byte
	out = field(out, innerHeaderStream, binary.LittleEndian.AppendUint32(nil, inner.InnerRandomStreamID))
	out = field(out, innerHeaderKey, inner.InnerRandomStreamKey)
	for _, binary := range inner.Binaries {
		out = field(out, innerHeaderBinary, slices.Concat([]byte{binary.MemoryProtection}, binary.Content))
	}
	return field(out, innerHeaderEnd, nil)
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, fmt.Errorf("compressing the database: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compressing the database: %w", err)
	}
	return buf.Bytes(), nil
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decompressing the database: %w", err)
	}
	defer zr.Close()

	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("decompressing the database: %w", err)
	}
	return out, nil
}

// setTimeFormat matches the way times are written to the format version: KDBX
// 3.1 spells them out, KDBX 4 stores them as a binary timestamp.
//
// gokeepasslib has an option for this, but it walks the tree by value, so it
// only ever reaches the root group's own times; it also clears every entry's
// expiry flag on the way past, and dereferences times that may not be there.
func setTimeFormat(raw *gokeepasslib.Database, h *header) {
	formatted := !h.isKDBX4()

	meta := raw.Content.Meta
	for _, t := range []*w.TimeWrapper{
		meta.SettingsChanged, meta.DatabaseNameChanged, meta.DatabaseDescriptionChanged,
		meta.DefaultUserNameChanged, meta.MasterKeyChanged, meta.RecycleBinChanged,
		meta.EntryTemplatesGroupChanged,
	} {
		setFormatted(t, formatted)
	}
	for i := range meta.CustomData {
		setFormatted(meta.CustomData[i].LastModificationTime, formatted)
	}
	for i := range meta.CustomIcons {
		setFormatted(meta.CustomIcons[i].LastModificationTime, formatted)
	}
	for i := range raw.Content.Root.DeletedObjects {
		setFormatted(raw.Content.Root.DeletedObjects[i].DeletionTime, formatted)
	}

	groups := raw.Content.Root.Groups
	for i := range groups {
		setGroupTimeFormat(&groups[i], formatted)
	}
}

func setGroupTimeFormat(g *gokeepasslib.Group, formatted bool) {
	setTimesFormatted(&g.Times, formatted)
	for i := range g.CustomData {
		setFormatted(g.CustomData[i].LastModificationTime, formatted)
	}
	for i := range g.Entries {
		setEntryTimeFormat(&g.Entries[i], formatted)
	}
	for i := range g.Groups {
		setGroupTimeFormat(&g.Groups[i], formatted)
	}
}

func setEntryTimeFormat(e *gokeepasslib.Entry, formatted bool) {
	setTimesFormatted(&e.Times, formatted)
	for i := range e.CustomData {
		setFormatted(e.CustomData[i].LastModificationTime, formatted)
	}
	for i := range e.Histories {
		for j := range e.Histories[i].Entries {
			setEntryTimeFormat(&e.Histories[i].Entries[j], formatted)
		}
	}
}

func setTimesFormatted(times *gokeepasslib.TimeData, formatted bool) {
	for _, t := range []*w.TimeWrapper{
		times.CreationTime, times.LastModificationTime, times.LastAccessTime,
		times.ExpiryTime, times.LocationChanged,
	} {
		setFormatted(t, formatted)
	}
}

func setFormatted(t *w.TimeWrapper, formatted bool) {
	if t != nil {
		t.Formatted = formatted
	}
}

// syncBridge copies the header this package owns into the structure
// gokeepasslib's content model reads, which it consults when locking and
// unlocking protected values and when storing attachments.
func (db *DB) syncBridge() {
	fh := db.raw.Header.FileHeaders
	fh.CipherID = db.header.cipherID
	fh.CompressionFlags = db.header.compression
	fh.MasterSeed = db.header.masterSeed
	fh.EncryptionIV = db.header.encryptionIV

	if db.header.isKDBX4() {
		ensureInnerHeader(db.raw)
		fh.InnerRandomStreamID = db.raw.Content.InnerHeader.InnerRandomStreamID
		fh.ProtectedStreamKey = db.raw.Content.InnerHeader.InnerRandomStreamKey
		return
	}

	fh.TransformSeed = db.header.transformSeed
	fh.TransformRounds = db.header.transformRounds
	fh.ProtectedStreamKey = db.header.protectedStreamKey
	fh.StreamStartBytes = db.header.streamStartBytes
	fh.InnerRandomStreamID = db.header.innerStreamID
}
