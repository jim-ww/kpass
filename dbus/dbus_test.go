package dbus

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"testing"
)

type secret struct {
	Session     ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func TestRoundTrip(t *testing.T) {
	m := &Message{Type: TypeMethodCall, Serial: 7, Path: "/a/b", Interface: "x.Y", Member: "Z", Destination: "x.dest",
		Body: []any{
			"hi", uint32(3), true, int64(-5), byte(9), int16(-2),
			[]ObjectPath{"/p", "/q"}, []ObjectPath{},
			map[string]string{"k": "v", "a": "b"},
			map[string]Variant{"Label": MakeVariant("x"), "Attrs": MakeVariant(map[string]string{"u": "w"})},
			map[ObjectPath]secret{"/i": {"/s", []byte{1}, []byte("pw"), "text/plain"}},
			[]byte{},
		}}
	data, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := readMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != m.Path || got.Interface != m.Interface || got.Member != m.Member || got.Serial != 7 || got.Destination != "x.dest" {
		t.Fatalf("header = %+v", got)
	}
	want := []any{"hi", uint32(3), true, int64(-5), byte(9), int16(-2)}
	for i, w := range want {
		if !reflect.DeepEqual(got.Body[i], w) {
			t.Errorf("body[%d] = %#v, want %#v", i, got.Body[i], w)
		}
	}
	if paths := got.Body[6].([]any); len(paths) != 2 || paths[1] != ObjectPath("/q") {
		t.Errorf("paths = %#v", paths)
	}
	if got.Body[7] != nil && len(got.Body[7].([]any)) != 0 {
		t.Errorf("empty array = %#v", got.Body[7])
	}
	if dict := got.Body[8].(map[string]any); dict["k"] != "v" || dict["a"] != "b" {
		t.Errorf("dict = %#v", dict)
	}
	props := got.Body[9].(map[string]any)
	if props["Label"].(Variant).Value != "x" || props["Attrs"].(Variant).Value.(map[string]any)["u"] != "w" {
		t.Errorf("variants = %#v", props)
	}
	s := got.Body[10].(map[string]any)["/i"].([]any)
	if s[0] != ObjectPath("/s") || string(s[2].([]byte)) != "pw" || s[3] != "text/plain" {
		t.Errorf("struct = %#v", s)
	}
	if b := got.Body[11].([]byte); len(b) != 0 {
		t.Errorf("empty bytes = %#v", b)
	}
}

func TestSessionBus(t *testing.T) {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Skip("no session bus")
	}
	server, err := SessionBus()
	if err != nil {
		t.Skip("cannot reach the session bus:", err)
	}
	defer server.Close()
	name := fmt.Sprintf("org.kpass.Test%d", os.Getpid())
	code, err := server.RequestName(name, NameFlagDoNotQueue)
	if err != nil {
		t.Skip("this bus does not let names be owned:", err)
	}
	if code != NameReplyPrimary {
		t.Fatalf("RequestName() = %d", code)
	}
	server.Handle(func(m *Message) {
		if m.Member == "Echo" {
			server.Reply(m, m.Body[0], map[string]string{"from": m.Sender})
			return
		}
		server.ReplyError(m, ErrUnknownMethod, "no "+m.Member)
	})

	client, err := SessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	reply, err := client.Call(name, "/", "org.kpass.Test", "Echo", "ping")
	if err != nil {
		t.Fatalf("Call() = %v", err)
	}
	if reply.Body[0] != "ping" || reply.Body[1].(map[string]any)["from"] != client.Name {
		t.Errorf("reply = %#v", reply.Body)
	}
	if _, err := client.Call(name, "/", "org.kpass.Test", "Nope"); err == nil {
		t.Error("an unknown method succeeded")
	}
}
