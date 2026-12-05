package secrets

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/jim/kpass/dbus"
	"github.com/jim/kpass/kdbx"
)

func unix(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.Unix())
}

// properties answers org.freedesktop.DBus.Properties for every object.
func (s *Service) properties(c call) {
	kind := s.kind(c.Path)
	switch c.Member {
	case "Get":
		if !c.args(2) {
			return
		}
		name, _ := c.Body[1].(string)
		all, ok := s.propertyValues(c, kind)
		if !ok {
			return
		}
		v, ok := all[name]
		if !ok {
			c.failf(dbus.ErrUnknownProperty, "no property %s", name)
			return
		}
		c.reply(v)
	case "GetAll":
		all, ok := s.propertyValues(c, kind)
		if !ok {
			return
		}
		c.reply(all)
	case "Set":
		if !c.args(3) {
			return
		}
		name, _ := c.Body[1].(string)
		value, _ := c.Body[2].(dbus.Variant)
		s.setProperty(c, kind, name, value.Value)
	default:
		c.fail(dbus.ErrUnknownMethod, c.Member)
	}
}

func (s *Service) propertyValues(c call, kind string) (map[string]dbus.Variant, bool) {
	v := dbus.MakeVariant
	st, _ := s.open()
	unlocked := st != nil && st.exposed != nil
	switch kind {
	case "service":
		collections := []dbus.ObjectPath{}
		if s.exposed() {
			collections = append(collections, s.collectionPath())
		}
		return map[string]dbus.Variant{"Collections": v(collections)}, true

	case "collection":
		items := []dbus.ObjectPath{}
		label := filepath.Base(s.Path)
		if i := strings.LastIndex(label, "."); i >= 0 {
			label = label[:i]
		}
		var created, modified uint64
		if unlocked {
			for _, e := range itemsOf(st) {
				items = append(items, s.itemPath(e))
			}
			label = st.db.Name()
			if root, err := st.db.Root(); err == nil {
				created, modified = unix(root.Created()), unix(root.Modified())
			}
		}
		return map[string]dbus.Variant{
			"Items": v(items), "Label": v(label), "Locked": v(!unlocked),
			"Created": v(created), "Modified": v(modified),
		}, true

	case "item":
		if !unlocked {
			return map[string]dbus.Variant{
				"Locked": v(true), "Attributes": v(map[string]string{}), "Label": v(""),
				"Created": v(uint64(0)), "Modified": v(uint64(0)),
			}, true
		}
		e, ok := st.entry(s, c.Path)
		if !ok {
			c.fail(errNoSuchObj, "no such item")
			return nil, false
		}
		return map[string]dbus.Variant{
			"Locked": v(false), "Attributes": v(attributes(e, st.exposed)), "Label": v(e.Title()),
			"Created": v(unix(e.Created())), "Modified": v(unix(e.Modified())),
		}, true

	case "session", "prompt":
		return map[string]dbus.Variant{}, true
	}
	c.failf(dbus.ErrUnknownObject, "no object at %s", c.Path)
	return nil, false
}

func itemsOf(st *state) []*kdbx.Entry { return items(st.exposed) }

func (s *Service) setProperty(c call, kind, name string, value any) {
	switch {
	case kind == "item" && name == "Label":
		label, ok := value.(string)
		if !ok {
			c.fail(dbus.ErrInvalidArgs, "Label is a string")
			return
		}
		s.change(c, func(e *kdbx.Entry) error { return setLabel(e, label) })
	case kind == "item" && name == "Attributes":
		attrs := stringMap(value)
		s.change(c, func(e *kdbx.Entry) error { return setAttributes(e, attrs) })
	case kind == "collection" && name == "Label":
		label, ok := value.(string)
		if !ok {
			c.fail(dbus.ErrInvalidArgs, "Label is a string")
			return
		}
		s.write.Lock()
		defer s.write.Unlock()
		st, _ := s.open()
		if st == nil || st.exposed == nil {
			c.fail(errLocked, "the collection is locked")
			return
		}
		st.db.SetName(label)
		if err := s.Vault.Save(st.db); err != nil {
			c.fail(dbus.ErrFailed, err.Error())
			return
		}
		c.reply()
	default:
		c.failf(dbus.ErrPropertyReadOnly, "%s cannot be set", name)
	}
}

// introspection describes an object, for tools that look before calling.
func introspection(kind string) string {
	var iface string
	switch kind {
	case "service":
		iface = `<interface name="org.freedesktop.Secret.Service">
<method name="OpenSession"><arg name="algorithm" type="s" direction="in"/><arg name="input" type="v" direction="in"/><arg name="output" type="v" direction="out"/><arg name="result" type="o" direction="out"/></method>
<method name="CreateCollection"><arg name="properties" type="a{sv}" direction="in"/><arg name="alias" type="s" direction="in"/><arg name="collection" type="o" direction="out"/><arg name="prompt" type="o" direction="out"/></method>
<method name="SearchItems"><arg name="attributes" type="a{ss}" direction="in"/><arg name="unlocked" type="ao" direction="out"/><arg name="locked" type="ao" direction="out"/></method>
<method name="Unlock"><arg name="objects" type="ao" direction="in"/><arg name="unlocked" type="ao" direction="out"/><arg name="prompt" type="o" direction="out"/></method>
<method name="Lock"><arg name="objects" type="ao" direction="in"/><arg name="locked" type="ao" direction="out"/><arg name="Prompt" type="o" direction="out"/></method>
<method name="GetSecrets"><arg name="items" type="ao" direction="in"/><arg name="session" type="o" direction="in"/><arg name="secrets" type="a{o(oayays)}" direction="out"/></method>
<method name="ReadAlias"><arg name="name" type="s" direction="in"/><arg name="collection" type="o" direction="out"/></method>
<method name="SetAlias"><arg name="name" type="s" direction="in"/><arg name="collection" type="o" direction="in"/></method>
<property name="Collections" type="ao" access="read"/>
</interface>`
	case "collection":
		iface = `<interface name="org.freedesktop.Secret.Collection">
<method name="Delete"><arg name="prompt" type="o" direction="out"/></method>
<method name="SearchItems"><arg name="attributes" type="a{ss}" direction="in"/><arg name="results" type="ao" direction="out"/></method>
<method name="CreateItem"><arg name="properties" type="a{sv}" direction="in"/><arg name="secret" type="(oayays)" direction="in"/><arg name="replace" type="b" direction="in"/><arg name="item" type="o" direction="out"/><arg name="prompt" type="o" direction="out"/></method>
<signal name="ItemCreated"><arg name="item" type="o"/></signal>
<signal name="ItemDeleted"><arg name="item" type="o"/></signal>
<signal name="ItemChanged"><arg name="item" type="o"/></signal>
<property name="Items" type="ao" access="read"/>
<property name="Label" type="s" access="readwrite"/>
<property name="Locked" type="b" access="read"/>
<property name="Created" type="t" access="read"/>
<property name="Modified" type="t" access="read"/>
</interface>`
	case "item":
		iface = `<interface name="org.freedesktop.Secret.Item">
<method name="Delete"><arg name="Prompt" type="o" direction="out"/></method>
<method name="GetSecret"><arg name="session" type="o" direction="in"/><arg name="secret" type="(oayays)" direction="out"/></method>
<method name="SetSecret"><arg name="secret" type="(oayays)" direction="in"/></method>
<property name="Locked" type="b" access="read"/>
<property name="Attributes" type="a{ss}" access="readwrite"/>
<property name="Label" type="s" access="readwrite"/>
<property name="Created" type="t" access="read"/>
<property name="Modified" type="t" access="read"/>
</interface>`
	case "session":
		iface = `<interface name="org.freedesktop.Secret.Session"><method name="Close"/></interface>`
	case "prompt":
		iface = `<interface name="org.freedesktop.Secret.Prompt">
<method name="Prompt"><arg name="window-id" type="s" direction="in"/></method>
<method name="Dismiss"/>
<signal name="Completed"><arg name="dismissed" type="b"/><arg name="result" type="v"/></signal>
</interface>`
	}
	return `<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>` + iface + `
<interface name="org.freedesktop.DBus.Properties">
<method name="Get"><arg name="interface" type="s" direction="in"/><arg name="name" type="s" direction="in"/><arg name="value" type="v" direction="out"/></method>
<method name="GetAll"><arg name="interface" type="s" direction="in"/><arg name="values" type="a{sv}" direction="out"/></method>
<method name="Set"><arg name="interface" type="s" direction="in"/><arg name="name" type="s" direction="in"/><arg name="value" type="v" direction="in"/></method>
</interface>
<interface name="org.freedesktop.DBus.Introspectable"><method name="Introspect"><arg name="xml" type="s" direction="out"/></method></interface>
</node>`
}
