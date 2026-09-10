package kdbx

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"
)

// A variant dictionary is the self-describing key/value format KDBX 4 uses for
// key derivation parameters and for plugin data in the header.
const variantDictionaryVersion uint16 = 0x0100

// Variant dictionary value types, as defined by the KDBX format.
const (
	variantUint32 byte = 0x04
	variantUint64 byte = 0x05
	variantBool   byte = 0x08
	variantInt32  byte = 0x0C
	variantInt64  byte = 0x0D
	variantString byte = 0x18
	variantBytes  byte = 0x42
	variantEnd    byte = 0x00
)

// variantDict preserves insertion order, because a dictionary read from a file
// has to be written back in the order it came in for the header bytes to match.
type variantDict struct {
	version uint16
	keys    []string
	values  map[string]variantValue
}

type variantValue struct {
	kind byte
	data []byte
}

func newVariantDict() *variantDict {
	return &variantDict{version: variantDictionaryVersion, values: map[string]variantValue{}}
}

func (d *variantDict) set(key string, kind byte, data []byte) {
	if _, ok := d.values[key]; !ok {
		d.keys = append(d.keys, key)
	}
	d.values[key] = variantValue{kind: kind, data: data}
}

func (d *variantDict) setBytes(key string, v []byte)  { d.set(key, variantBytes, slices.Clone(v)) }
func (d *variantDict) setString(key string, v string) { d.set(key, variantString, []byte(v)) }

func (d *variantDict) setUint32(key string, v uint32) {
	d.set(key, variantUint32, binary.LittleEndian.AppendUint32(nil, v))
}

func (d *variantDict) setUint64(key string, v uint64) {
	d.set(key, variantUint64, binary.LittleEndian.AppendUint64(nil, v))
}

func (d *variantDict) bytes(key string) ([]byte, bool) {
	v, ok := d.values[key]
	return v.data, ok
}

func (d *variantDict) uint32(key string) (uint32, bool) {
	v, ok := d.values[key]
	if !ok || len(v.data) != 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(v.data), true
}

func (d *variantDict) uint64(key string) (uint64, bool) {
	v, ok := d.values[key]
	if !ok {
		return 0, false
	}
	switch len(v.data) {
	case 4:
		return uint64(binary.LittleEndian.Uint32(v.data)), true
	case 8:
		return binary.LittleEndian.Uint64(v.data), true
	default:
		return 0, false
	}
}

func readVariantDict(data []byte) (*variantDict, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("variant dictionary is %d bytes, too short to hold a version", len(data))
	}

	d := newVariantDict()
	d.version = binary.LittleEndian.Uint16(data[:2])
	if d.version>>8 != variantDictionaryVersion>>8 {
		return nil, fmt.Errorf("unsupported variant dictionary version %#04x", d.version)
	}

	r := &reader{data: data, pos: 2}
	for {
		kind, err := r.byte()
		if err != nil {
			return nil, err
		}
		if kind == variantEnd {
			return d, nil
		}

		keyLen, err := r.uint32()
		if err != nil {
			return nil, err
		}
		key, err := r.take(int(keyLen))
		if err != nil {
			return nil, err
		}
		valueLen, err := r.uint32()
		if err != nil {
			return nil, err
		}
		value, err := r.take(int(valueLen))
		if err != nil {
			return nil, err
		}
		d.set(string(key), kind, value)
	}
}

func (d *variantDict) marshal() []byte {
	out := binary.LittleEndian.AppendUint16(nil, d.version)
	for _, key := range d.keys {
		v := d.values[key]
		out = append(out, v.kind)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(key)))
		out = append(out, key...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(v.data)))
		out = append(out, v.data...)
	}
	return append(out, variantEnd)
}

// reader walks a byte slice, reporting a truncated file rather than panicking
// on one.
type reader struct {
	data []byte
	pos  int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, fmt.Errorf("reading %d bytes at offset %d: %w", n, r.pos, io.ErrUnexpectedEOF)
	}
	out := r.data[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *reader) byte() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) uint16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *reader) uint32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *reader) uint64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}
