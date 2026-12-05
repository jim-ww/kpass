// Package dbus speaks just enough of the D-Bus protocol for kpass to offer a
// service on the session bus: connecting and authenticating, encoding and
// decoding messages, calling methods, and answering calls. It depends on
// nothing but the standard library.
package dbus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
)

// ObjectPath and Signature are strings with their own D-Bus types.
type (
	ObjectPath string
	Signature  string
)

// Variant is a value carrying its own type.
type Variant struct {
	Sig   Signature
	Value any
}

// MakeVariant wraps a value, deriving its type from its Go type.
func MakeVariant(v any) Variant {
	return Variant{Sig: Signature(signatureOf(reflect.TypeOf(v))), Value: v}
}

var (
	objectPathType = reflect.TypeOf(ObjectPath(""))
	signatureType  = reflect.TypeOf(Signature(""))
	variantType    = reflect.TypeOf(Variant{})
)

// signatureOf maps a Go type to its D-Bus type.
func signatureOf(t reflect.Type) string {
	switch t {
	case objectPathType:
		return "o"
	case signatureType:
		return "g"
	case variantType:
		return "v"
	}
	switch t.Kind() {
	case reflect.Bool:
		return "b"
	case reflect.Uint8:
		return "y"
	case reflect.Int16:
		return "n"
	case reflect.Uint16:
		return "q"
	case reflect.Int32:
		return "i"
	case reflect.Uint32:
		return "u"
	case reflect.Int64:
		return "x"
	case reflect.Uint64:
		return "t"
	case reflect.Float64:
		return "d"
	case reflect.String:
		return "s"
	case reflect.Slice:
		return "a" + signatureOf(t.Elem())
	case reflect.Map:
		return "a{" + signatureOf(t.Key()) + signatureOf(t.Elem()) + "}"
	case reflect.Struct:
		var b strings.Builder
		b.WriteByte('(')
		for i := range t.NumField() {
			b.WriteString(signatureOf(t.Field(i).Type))
		}
		b.WriteByte(')')
		return b.String()
	}
	panic(fmt.Sprintf("dbus: no D-Bus type for %s", t))
}

// alignment is how many bytes a value of the type starting with c aligns to.
func alignment(c byte) int {
	switch c {
	case 'n', 'q':
		return 2
	case 'b', 'i', 'u', 's', 'o', 'a':
		return 4
	case 'x', 't', 'd', '(', '{':
		return 8
	}
	return 1 // y, g, v
}

// encoder writes values in the little-endian wire format.
type encoder struct {
	buf bytes.Buffer
	// offset is where buf starts within the message, for alignment.
	offset int
}

func (e *encoder) align(n int) {
	for (e.offset+e.buf.Len())%n != 0 {
		e.buf.WriteByte(0)
	}
}

func (e *encoder) uint32(v uint32) {
	e.align(4)
	e.buf.Write(binary.LittleEndian.AppendUint32(nil, v))
}

func (e *encoder) str(s string) {
	e.uint32(uint32(len(s)))
	e.buf.WriteString(s)
	e.buf.WriteByte(0)
}

func (e *encoder) sig(s string) {
	e.buf.WriteByte(byte(len(s)))
	e.buf.WriteString(s)
	e.buf.WriteByte(0)
}

func (e *encoder) value(v reflect.Value) {
	t := v.Type()
	switch t {
	case objectPathType:
		e.str(v.String())
		return
	case signatureType:
		e.sig(v.String())
		return
	case variantType:
		variant := v.Interface().(Variant)
		e.sig(string(variant.Sig))
		e.value(reflect.ValueOf(variant.Value))
		return
	}
	order := binary.LittleEndian
	switch t.Kind() {
	case reflect.Bool:
		b := uint32(0)
		if v.Bool() {
			b = 1
		}
		e.uint32(b)
	case reflect.Uint8:
		e.buf.WriteByte(byte(v.Uint()))
	case reflect.Int16:
		e.align(2)
		e.buf.Write(order.AppendUint16(nil, uint16(v.Int())))
	case reflect.Uint16:
		e.align(2)
		e.buf.Write(order.AppendUint16(nil, uint16(v.Uint())))
	case reflect.Int32:
		e.uint32(uint32(int32(v.Int())))
	case reflect.Uint32:
		e.uint32(uint32(v.Uint()))
	case reflect.Int64:
		e.align(8)
		e.buf.Write(order.AppendUint64(nil, uint64(v.Int())))
	case reflect.Uint64:
		e.align(8)
		e.buf.Write(order.AppendUint64(nil, v.Uint()))
	case reflect.Float64:
		e.align(8)
		e.buf.Write(order.AppendUint64(nil, math.Float64bits(v.Float())))
	case reflect.String:
		e.str(v.String())
	case reflect.Slice:
		e.array(signatureOf(t.Elem())[0], func() {
			if t.Elem().Kind() == reflect.Uint8 {
				e.buf.Write(v.Bytes())
				return
			}
			for i := range v.Len() {
				e.value(v.Index(i))
			}
		})
	case reflect.Map:
		keys := v.MapKeys()
		slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		e.array('{', func() {
			for _, k := range keys {
				e.align(8)
				e.value(k)
				e.value(v.MapIndex(k))
			}
		})
	case reflect.Struct:
		e.align(8)
		for i := range v.NumField() {
			e.value(v.Field(i))
		}
	default:
		panic(fmt.Sprintf("dbus: cannot encode %s", t))
	}
}

// array writes an array's length, then its elements, aligned for the element
// type even when there are none.
func (e *encoder) array(elem byte, body func()) {
	e.uint32(0)
	lengthAt := e.buf.Len() - 4
	e.align(alignment(elem))
	start := e.buf.Len()
	body()
	binary.LittleEndian.PutUint32(e.buf.Bytes()[lengthAt:], uint32(e.buf.Len()-start))
}

// decoder reads values of a known signature.
type decoder struct {
	data  []byte
	pos   int
	order binary.ByteOrder
	// offset is where data starts within the message, for alignment.
	offset int
	depth  int
}

var errShort = errors.New("dbus: message too short")

func (d *decoder) align(n int) error {
	for (d.offset+d.pos)%n != 0 {
		d.pos++
	}
	if d.pos > len(d.data) {
		return errShort
	}
	return nil
}

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || d.pos+n > len(d.data) {
		return nil, errShort
	}
	b := d.data[d.pos : d.pos+n]
	d.pos += n
	return b, nil
}

func (d *decoder) uint32() (uint32, error) {
	if err := d.align(4); err != nil {
		return 0, err
	}
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return d.order.Uint32(b), nil
}

func (d *decoder) str() (string, error) {
	n, err := d.uint32()
	if err != nil {
		return "", err
	}
	b, err := d.take(int(n) + 1)
	if err != nil {
		return "", err
	}
	return string(b[:n]), nil
}

func (d *decoder) sig() (string, error) {
	n, err := d.take(1)
	if err != nil {
		return "", err
	}
	b, err := d.take(int(n[0]) + 1)
	if err != nil {
		return "", err
	}
	return string(b[:n[0]]), nil
}

// nextType splits the first complete type off a signature.
func nextType(sig string) (string, string, error) {
	if sig == "" {
		return "", "", errors.New("dbus: empty signature")
	}
	switch sig[0] {
	case 'a':
		elem, rest, err := nextType(sig[1:])
		return "a" + elem, rest, err
	case '(', '{':
		closer := byte(')')
		if sig[0] == '{' {
			closer = '}'
		}
		inner := sig[1:]
		for inner != "" && inner[0] != closer {
			var err error
			if _, inner, err = nextType(inner); err != nil {
				return "", "", err
			}
		}
		if inner == "" {
			return "", "", fmt.Errorf("dbus: unterminated %q", sig)
		}
		n := len(sig) - len(inner) + 1
		return sig[:n], sig[n:], nil
	}
	return sig[:1], sig[1:], nil
}

// values decodes every value of a signature.
func (d *decoder) values(sig string) ([]any, error) {
	var out []any
	for sig != "" {
		t, rest, err := nextType(sig)
		if err != nil {
			return nil, err
		}
		v, err := d.value(t)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		sig = rest
	}
	return out, nil
}

// value decodes one value. Arrays come back as []any, except byte arrays as
// []byte and dictionaries keyed by strings or paths as map[string]any;
// structures come back as []any.
func (d *decoder) value(t string) (any, error) {
	if d.depth > 64 {
		return nil, errors.New("dbus: nested too deeply")
	}
	d.depth++
	defer func() { d.depth-- }()

	fixed := func(n int) ([]byte, error) {
		if err := d.align(n); err != nil {
			return nil, err
		}
		return d.take(n)
	}
	switch t[0] {
	case 'y':
		b, err := d.take(1)
		if err != nil {
			return nil, err
		}
		return b[0], nil
	case 'b':
		v, err := d.uint32()
		return v != 0, err
	case 'n', 'q':
		b, err := fixed(2)
		if err != nil {
			return nil, err
		}
		if t[0] == 'n' {
			return int16(d.order.Uint16(b)), nil
		}
		return d.order.Uint16(b), nil
	case 'i':
		v, err := d.uint32()
		return int32(v), err
	case 'u':
		return d.uint32()
	case 'x', 't', 'd':
		b, err := fixed(8)
		if err != nil {
			return nil, err
		}
		v := d.order.Uint64(b)
		switch t[0] {
		case 'x':
			return int64(v), nil
		case 'd':
			return math.Float64frombits(v), nil
		}
		return v, nil
	case 's':
		return d.str()
	case 'o':
		s, err := d.str()
		return ObjectPath(s), err
	case 'g':
		s, err := d.sig()
		return Signature(s), err
	case 'v':
		s, err := d.sig()
		if err != nil {
			return nil, err
		}
		inner, rest, err := nextType(s)
		if err != nil || rest != "" {
			return nil, fmt.Errorf("dbus: bad variant signature %q", s)
		}
		v, err := d.value(inner)
		return Variant{Sig: Signature(s), Value: v}, err
	case '(':
		if err := d.align(8); err != nil {
			return nil, err
		}
		return d.values(t[1 : len(t)-1])
	case 'a':
		n, err := d.uint32()
		if err != nil {
			return nil, err
		}
		elem := t[1:]
		if err := d.align(alignment(elem[0])); err != nil {
			return nil, err
		}
		end := d.pos + int(n)
		if end > len(d.data) {
			return nil, errShort
		}
		if elem == "y" {
			b, _ := d.take(int(n))
			return slices.Clone(b), nil
		}
		if elem[0] == '{' {
			key, valueType, err := nextType(elem[1 : len(elem)-1])
			if err != nil {
				return nil, err
			}
			out := map[string]any{}
			for d.pos < end {
				if err := d.align(8); err != nil {
					return nil, err
				}
				k, err := d.value(key)
				if err != nil {
					return nil, err
				}
				v, err := d.value(valueType)
				if err != nil {
					return nil, err
				}
				out[fmt.Sprint(k)] = v
			}
			return out, nil
		}
		var out []any
		for d.pos < end {
			v, err := d.value(elem)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	return nil, fmt.Errorf("dbus: unknown type %q", t)
}
