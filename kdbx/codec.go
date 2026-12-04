package kdbx

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strconv"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20"
)

// xmlDeclaration is the prologue KeePass writes before the database XML.
const xmlDeclaration = `<?xml version="1.0" encoding="utf-8" standalone="yes"?>` + "\n"

// Inner header field identifiers, used by KDBX 4 to carry the protected value
// stream key and the attachments.
const (
	innerHeaderEnd    byte = 0x00
	innerHeaderStream byte = 0x01
	innerHeaderKey    byte = 0x02
	innerHeaderBinary byte = 0x03
)

// binaryData is one attachment's content. It is kept once per database and
// referred to by its index.
type binaryData struct {
	data      []byte
	protected bool
}

// content is what a file decrypts into.
type content struct {
	doc      *node // the KeePassFile element, protected values in plaintext
	binaries []binaryData
}

// decodeFile decrypts a KDBX file.
func decodeFile(data []byte, k *keyring) (*content, *header, error) {
	h, headerLen, err := readHeader(data)
	if err != nil {
		return nil, nil, err
	}
	body := data[headerLen:]
	var payload []byte

	derived, err := k.derive(h)
	if err != nil {
		return nil, nil, err
	}
	if h.isKDBX4() {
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

	c := &content{}
	streamID, streamKey := h.innerStreamID, h.protectedStreamKey
	if h.isKDBX4() {
		var consumed int
		if streamID, streamKey, c.binaries, consumed, err = readInnerHeader(payload); err != nil {
			return nil, nil, err
		}
		payload = payload[consumed:]
	}

	if c.doc, err = parseXML(payload); err != nil {
		return nil, nil, fmt.Errorf("reading the database: %w", err)
	}
	if c.doc.name != "KeePassFile" || c.doc.child("Root") == nil {
		return nil, nil, fmt.Errorf("reading the database: not a KeePass document")
	}
	if err := unprotect(c.doc, streamID, streamKey); err != nil {
		return nil, nil, err
	}
	if !h.isKDBX4() {
		if c.binaries, err = takeXMLBinaries(c.doc); err != nil {
			return nil, nil, err
		}
	}
	return c, h, nil
}

// encodeFile renders content as a KDBX file with header h. It changes the tree
// only in ways that read the same: times spelled the way the version spells
// them, and the header hash KDBX 3.1 keeps in the metadata.
func encodeFile(c *content, h *header, k *keyring) ([]byte, error) {
	derived, err := k.derive(h)
	if err != nil {
		return nil, err
	}

	kdbx4 := h.isKDBX4()
	respellTimes(c.doc, kdbx4)
	meta := c.doc.ensure("Meta")
	rawHeader := h.marshal()
	if kdbx4 {
		if hash := meta.child("HeaderHash"); hash != nil {
			meta.remove(hash)
		}
	} else {
		sum := sha256.Sum256(rawHeader)
		meta.set("HeaderHash", base64.StdEncoding.EncodeToString(sum[:]))
		// KDBX 3.1 carries attachments inside the XML, for the length of the
		// write only: in memory they live in one list whatever the version.
		binaries := xmlBinaries(c.binaries)
		meta.insert(binaries, "CustomData")
		defer meta.remove(binaries)
	}

	streamID, streamKey := h.innerStreamID, h.protectedStreamKey
	if kdbx4 {
		streamID, streamKey = innerStreamChaCha20, make([]byte, 64)
		if _, err := rand.Read(streamKey); err != nil {
			return nil, fmt.Errorf("generating the protected value key: %w", err)
		}
	}
	protected, err := protect(c.doc, streamID, streamKey)
	if err != nil {
		return nil, err
	}

	var xmlDoc bytes.Buffer
	xmlDoc.WriteString(xmlDeclaration)
	c.doc.write(&xmlDoc, 0, func(n *node) (string, bool) {
		v, ok := protected[n]
		return v, ok
	})

	payload := xmlDoc.Bytes()
	if kdbx4 {
		payload = append(writeInnerHeader(streamID, streamKey, c.binaries), payload...)
	}
	if h.compression == compressionGzip {
		if payload, err = gzipBytes(payload); err != nil {
			return nil, err
		}
	}

	out := slices.Clone(rawHeader)
	if kdbx4 {
		sum := sha256.Sum256(rawHeader)
		base := hmacBaseKey(h.masterSeed, derived)
		out = append(out, sum[:]...)
		out = append(out, headerHMAC(base, rawHeader)...)
		encrypted, err := encryptPayload(h, masterKey(h.masterSeed, derived), payload)
		if err != nil {
			return nil, err
		}
		out = append(out, splitHMACBlocks(base, encrypted)...)
	} else {
		blocks := slices.Concat(h.streamStartBytes, splitHashedBlocks(payload))
		encrypted, err := encryptPayload(h, masterKey(h.masterSeed, derived), blocks)
		if err != nil {
			return nil, err
		}
		out = append(out, encrypted...)
	}
	return out, nil
}

// protectedNodes lists the elements whose text is encrypted with the inner
// stream, in document order, which is the order the stream runs in.
func protectedNodes(doc *node) []*node {
	var out []*node
	doc.walk(func(n *node) {
		if len(n.children) == 0 && parseBool(n.attr("Protected")) {
			out = append(out, n)
		}
	})
	return out
}

// innerStream XORs data with the keystream protected values are encrypted
// with.
func innerStream(id uint32, key []byte, data []byte) error {
	switch id {
	case innerStreamChaCha20:
		sum := sha512.Sum512(key)
		stream, err := chacha20.NewUnauthenticatedCipher(sum[:32], sum[32:44])
		if err != nil {
			return err
		}
		stream.XORKeyStream(data, data)
	case innerStreamSalsa20:
		sum := sha256.Sum256(key)
		nonce := []byte{0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A}
		salsa20.XORKeyStream(data, data, nonce, &sum)
	default:
		return fmt.Errorf("unsupported inner stream %d", id)
	}
	return nil
}

// unprotect decrypts every protected value in place. The stream runs across
// all of them in document order, so they are decrypted as one run.
func unprotect(doc *node, id uint32, key []byte) error {
	nodes := protectedNodes(doc)
	if len(nodes) == 0 {
		return nil
	}
	parts := make([][]byte, len(nodes))
	for i, n := range nodes {
		raw, err := base64.StdEncoding.DecodeString(n.text)
		if err != nil {
			return fmt.Errorf("reading a protected value: %w", err)
		}
		parts[i] = raw
	}
	joined := slices.Concat(parts...)
	if err := innerStream(id, key, joined); err != nil {
		return err
	}
	for i, n := range nodes {
		n.text = string(joined[:len(parts[i])])
		joined = joined[len(parts[i]):]
	}
	return nil
}

// protect encrypts every protected value for writing, without touching the
// tree, and returns the text to write for each.
func protect(doc *node, id uint32, key []byte) (map[*node]string, error) {
	nodes := protectedNodes(doc)
	out := make(map[*node]string, len(nodes))
	if len(nodes) == 0 {
		return out, nil
	}
	var joined []byte
	for _, n := range nodes {
		joined = append(joined, n.text...)
	}
	if err := innerStream(id, key, joined); err != nil {
		return nil, err
	}
	for _, n := range nodes {
		out[n] = base64.StdEncoding.EncodeToString(joined[:len(n.text)])
		joined = joined[len(n.text):]
	}
	return out, nil
}

// takeXMLBinaries removes the attachments a KDBX 3.1 document carries in its
// metadata and returns them, indexed by their identifiers.
func takeXMLBinaries(doc *node) ([]binaryData, error) {
	meta := doc.child("Meta")
	list := meta.child("Binaries")
	if list == nil {
		return nil, nil
	}
	meta.remove(list)

	var out []binaryData
	for _, b := range list.all("Binary") {
		id, err := strconv.Atoi(b.attr("ID"))
		if err != nil || id < 0 || id > 1<<20 {
			return nil, fmt.Errorf("an attachment has no usable ID")
		}
		data, err := decodeXMLBinary(b)
		if err != nil {
			return nil, fmt.Errorf("reading attachment %d: %w", id, err)
		}
		for len(out) <= id {
			out = append(out, binaryData{})
		}
		out[id] = binaryData{data: data, protected: parseBool(b.attr("Protected"))}
	}
	return out, nil
}

// decodeXMLBinary reads an attachment as XML carries it: a protected one is
// raw bytes once the stream is undone, anything else is base64, gzipped when
// it says so.
func decodeXMLBinary(b *node) ([]byte, error) {
	if parseBool(b.attr("Protected")) {
		return []byte(b.text), nil
	}
	data, err := base64.StdEncoding.DecodeString(b.text)
	if err != nil {
		return nil, fmt.Errorf("content is not valid base64: %w", err)
	}
	if !parseBool(b.attr("Compressed")) {
		return data, nil
	}
	return gunzip(data)
}

// xmlBinaries renders attachments the way KDBX 3.1 and an XML export carry
// them.
func xmlBinaries(binaries []binaryData) *node {
	list := newNode("Binaries", "")
	for i, b := range binaries {
		n := newNode("Binary", "")
		n.setAttr("ID", strconv.Itoa(i))
		if b.protected {
			n.setAttr("Protected", "True")
			n.text = string(b.data)
		} else if compressed, err := gzipBytes(b.data); err == nil {
			n.setAttr("Compressed", "True")
			n.text = base64.StdEncoding.EncodeToString(compressed)
		} else {
			n.text = base64.StdEncoding.EncodeToString(b.data)
		}
		list.children = append(list.children, n)
	}
	return list
}

func readInnerHeader(payload []byte) (streamID uint32, streamKey []byte, binaries []binaryData, consumed int, err error) {
	r := &reader{data: payload}
	for {
		id, err := r.byte()
		if err != nil {
			return 0, nil, nil, 0, fmt.Errorf("reading the inner header: %w", err)
		}
		size, err := r.uint32()
		if err != nil {
			return 0, nil, nil, 0, fmt.Errorf("reading the inner header: %w", err)
		}
		value, err := r.take(int(size))
		if err != nil {
			return 0, nil, nil, 0, fmt.Errorf("reading inner header field %d: %w", id, err)
		}

		switch id {
		case innerHeaderEnd:
			if streamID != innerStreamSalsa20 && streamID != innerStreamChaCha20 {
				return 0, nil, nil, 0, fmt.Errorf("unsupported inner stream %d", streamID)
			}
			return streamID, streamKey, binaries, r.pos, nil
		case innerHeaderStream:
			if len(value) != 4 {
				return 0, nil, nil, 0, fmt.Errorf("inner stream id is %d bytes, want 4", len(value))
			}
			streamID = binary.LittleEndian.Uint32(value)
		case innerHeaderKey:
			streamKey = slices.Clone(value)
		case innerHeaderBinary:
			if len(value) == 0 {
				return 0, nil, nil, 0, fmt.Errorf("an attachment has no protection flag")
			}
			binaries = append(binaries, binaryData{data: slices.Clone(value[1:]), protected: value[0]&1 != 0})
		default:
			return 0, nil, nil, 0, fmt.Errorf("unknown inner header field %d", id)
		}
	}
}

func writeInnerHeader(streamID uint32, streamKey []byte, binaries []binaryData) []byte {
	field := func(out []byte, id byte, value []byte) []byte {
		out = append(out, id)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(value)))
		return append(out, value...)
	}

	var out []byte
	out = field(out, innerHeaderStream, binary.LittleEndian.AppendUint32(nil, streamID))
	out = field(out, innerHeaderKey, streamKey)
	for _, b := range binaries {
		flag := byte(0)
		if b.protected {
			flag = 1
		}
		out = field(out, innerHeaderBinary, slices.Concat([]byte{flag}, b.data))
	}
	return field(out, innerHeaderEnd, nil)
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, fmt.Errorf("compressing: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compressing: %w", err)
	}
	return buf.Bytes(), nil
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decompressing: %w", err)
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("decompressing: %w", err)
	}
	return out, nil
}
