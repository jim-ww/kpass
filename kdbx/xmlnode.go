package kdbx

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strings"
)

// node is a schema-agnostic representation of an XML element. It exists so that
// a KDBX document can be compared against a re-encoding of the parsed model
// without the comparison itself depending on which elements the model knows
// about: anything the model silently dropped shows up as a node present on one
// side and absent on the other.
type node struct {
	name     string
	attrs    []xml.Attr
	text     string
	children []*node
}

// parseXML builds a node tree from a KDBX XML document.
func parseXML(data []byte) (*node, error) {
	// The decoder reads the bytes directly: turning a twelve megabyte document
	// into a string first would copy all of it for nothing.
	dec := xml.NewDecoder(bytes.NewReader(data))

	// Nodes come from one growing block rather than one allocation each: a
	// database of any size is mostly small elements, and the allocator is the
	// cost that shows up.
	slab := make([]node, 0, 4096)
	stack := make([]*node, 0, 32)
	var root *node

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsing XML: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			if len(slab) == cap(slab) {
				slab = make([]node, 0, cap(slab)*2)
			}
			slab = append(slab, node{name: t.Name.Local, attrs: normalizeAttrs(t.Attr)})
			n := &slab[len(slab)-1]
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			} else if root == nil {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("parsing XML: unbalanced closing tag %s", t.Name.Local)
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(t)
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("parsing XML: no root element")
	}
	return root, nil
}

// content returns the element's text. Whitespace is only meaningful in leaves:
// in a node with children it is the encoder's indentation, and trimming it
// keeps a difference in indentation style from reading as a difference in data.
func (n *node) content() string {
	if len(n.children) > 0 {
		return strings.TrimSpace(n.text)
	}
	return n.text
}

func (n *node) attrString() string {
	if len(n.attrs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, a := range n.attrs {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%q", a.Name.Local, a.Value)
	}
	return b.String()
}

// defaultFalseAttrs are boolean attributes whose absence means false. KeePassXC
// omits them when false while the Go encoder writes them out explicitly;
// dropping them from both sides keeps that spelling difference from being
// mistaken for a change in data.
var defaultFalseAttrs = map[string]bool{
	"Protected":  true,
	"Compressed": true,
}

func normalizeAttrs(attrs []xml.Attr) []xml.Attr {
	out := make([]xml.Attr, 0, len(attrs))
	for _, a := range attrs {
		if defaultFalseAttrs[a.Name.Local] && strings.EqualFold(a.Value, "False") {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b xml.Attr) int {
		return strings.Compare(a.Name.Local, b.Name.Local)
	})
	if len(out) == 0 {
		return nil
	}
	return out
}
