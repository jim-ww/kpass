package kdbx

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strings"
)

// node is an XML element. The database is held as a tree of them rather than
// as Go structs, so that whatever kpass does not know about (another client's
// settings, a newer format's elements) is carried through a save untouched
// instead of being dropped by a struct that has no field for it.
//
// A leaf holds text; an element with children holds none, since the only text
// between elements in a KeePass document is indentation.
type node struct {
	name     string
	attrs    []xml.Attr
	text     string
	children []*node
}

// parseXML builds a node tree from an XML document and returns its root.
func parseXML(data []byte) (*node, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))

	// Nodes come from one growing block rather than one allocation each: a
	// database is mostly small elements, and the allocator is the cost that
	// shows up.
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
			attrs := make([]xml.Attr, len(t.Attr))
			for i, a := range t.Attr {
				attrs[i] = xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: a.Value}
			}
			slab = append(slab, node{name: t.Name.Local, attrs: attrs})
			n := &slab[len(slab)-1]
			switch {
			case len(stack) > 0:
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			case root == nil:
				root = n
			default:
				return nil, fmt.Errorf("parsing XML: more than one root element")
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("parsing XML: unbalanced closing tag %s", t.Name.Local)
			}
			n := stack[len(stack)-1]
			if len(n.children) > 0 {
				if strings.TrimSpace(n.text) != "" {
					return nil, fmt.Errorf("parsing XML: %s mixes text with elements", n.name)
				}
				n.text = ""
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

// write renders the tree indented with tabs, as KeePass clients write it.
// value, when given, supplies the text to write for a node in place of its own,
// which is how protected values go out encrypted without the tree changing.
func (n *node) write(w *bytes.Buffer, depth int, value func(*node) (string, bool)) {
	indent := strings.Repeat("\t", depth)
	w.WriteString(indent)
	w.WriteByte('<')
	w.WriteString(n.name)
	for _, a := range n.attrs {
		w.WriteByte(' ')
		w.WriteString(a.Name.Local)
		w.WriteString(`="`)
		xml.EscapeText(w, []byte(a.Value))
		w.WriteByte('"')
	}

	if len(n.children) > 0 {
		w.WriteString(">\n")
		for _, c := range n.children {
			c.write(w, depth+1, value)
		}
		w.WriteString(indent)
	} else {
		text := n.text
		if value != nil {
			if replaced, ok := value(n); ok {
				text = replaced
			}
		}
		if text == "" {
			w.WriteString("/>\n")
			return
		}
		w.WriteByte('>')
		xml.EscapeText(w, []byte(text))
	}
	w.WriteString("</")
	w.WriteString(n.name)
	w.WriteString(">\n")
}

// walk visits the node and its descendants in document order.
func (n *node) walk(visit func(*node)) {
	visit(n)
	for _, c := range n.children {
		c.walk(visit)
	}
}

func newNode(name, text string) *node { return &node{name: name, text: text} }

// child returns the first child with the name, or nil.
func (n *node) child(name string) *node {
	if n == nil {
		return nil
	}
	for _, c := range n.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

// path follows a chain of child names, returning nil if any is missing.
func (n *node) path(names ...string) *node {
	for _, name := range names {
		n = n.child(name)
	}
	return n
}

// all returns every child with the name.
func (n *node) all(name string) []*node {
	if n == nil {
		return nil
	}
	var out []*node
	for _, c := range n.children {
		if c.name == name {
			out = append(out, c)
		}
	}
	return out
}

// get returns the text of the named child, or "".
func (n *node) get(name string) string {
	if c := n.child(name); c != nil {
		return c.text
	}
	return ""
}

// set gives the named child a value, adding it at the end if it is missing.
func (n *node) set(name, value string) *node {
	c := n.child(name)
	if c == nil {
		c = newNode(name, "")
		n.children = append(n.children, c)
	}
	c.text = value
	return c
}

// ensure returns the named child, adding an empty one if it is missing.
func (n *node) ensure(name string) *node {
	if c := n.child(name); c != nil {
		return c
	}
	c := newNode(name, "")
	n.children = append(n.children, c)
	return c
}

// insert adds a child before the first existing child with one of the given
// names, or at the end. It is how new elements land where KeePass clients put
// them.
func (n *node) insert(c *node, before ...string) {
	i := slices.IndexFunc(n.children, func(x *node) bool { return slices.Contains(before, x.name) })
	if i < 0 {
		n.children = append(n.children, c)
		return
	}
	n.children = slices.Insert(n.children, i, c)
}

// remove takes a child out, reporting whether it was there.
func (n *node) remove(c *node) bool {
	i := slices.Index(n.children, c)
	if i < 0 {
		return false
	}
	n.children = slices.Delete(n.children, i, i+1)
	return true
}

func (n *node) attr(name string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (n *node) setAttr(name, value string) {
	for i, a := range n.attrs {
		if a.Name.Local == name {
			n.attrs[i].Value = value
			return
		}
	}
	n.attrs = append(n.attrs, xml.Attr{Name: xml.Name{Local: name}, Value: value})
}

func (n *node) dropAttr(name string) {
	n.attrs = slices.DeleteFunc(n.attrs, func(a xml.Attr) bool { return a.Name.Local == name })
}

// clone copies the node and everything below it.
func (n *node) clone() *node {
	c := &node{name: n.name, attrs: slices.Clone(n.attrs), text: n.text}
	c.children = make([]*node, len(n.children))
	for i, child := range n.children {
		c.children[i] = child.clone()
	}
	return c
}

// difference returns where two trees first differ, or "" if they are the same.
// Attribute order does not count, nor does an attribute that says false where
// the other side leaves it out, which means the same thing.
func difference(a, b *node, at string) string {
	at += "/" + a.name
	if a.name != b.name {
		return fmt.Sprintf("%s: element %s became %s", at, a.name, b.name)
	}
	if !sameAttrs(a.attrs, b.attrs) {
		return at + ": attributes differ"
	}
	if a.text != b.text {
		return at + ": text differs"
	}
	if len(a.children) != len(b.children) {
		return fmt.Sprintf("%s: %d children became %d", at, len(a.children), len(b.children))
	}
	for i := range a.children {
		if d := difference(a.children[i], b.children[i], at); d != "" {
			return d
		}
	}
	return ""
}

func sameAttrs(a, b []xml.Attr) bool {
	norm := func(attrs []xml.Attr) []string {
		var out []string
		for _, x := range attrs {
			if strings.EqualFold(x.Value, "False") && (x.Name.Local == "Protected" || x.Name.Local == "Compressed") {
				continue
			}
			out = append(out, x.Name.Local+"="+x.Value)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(a), norm(b))
}
