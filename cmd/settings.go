package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

// settings resolves a configuration key from, in order: a value set by the
// program, a flag given on the command line, a KPGO_ environment variable, the
// configuration file, the flag's default, and the built-in default.
//
// Keys are dotted paths: "generate.length" is the length field of the generate
// object in the file, and KPGO_GENERATE_LENGTH in the environment.
type settings struct {
	file      string
	config    map[string]any
	overrides map[string]any
	flags     map[string]*pflag.Flag
	defaults  map[string]any
}

func newSettings() *settings {
	return &settings{
		config:    map[string]any{},
		overrides: map[string]any{},
		flags:     map[string]*pflag.Flag{},
		defaults:  map[string]any{},
	}
}

// load reads the configuration file at path. A missing file is not an error:
// every setting has a default.
func (s *settings) load(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading configuration: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree map[string]any
	if err := dec.Decode(&tree); err != nil {
		return fmt.Errorf("reading configuration %s: %w", path, err)
	}

	config := map[string]any{}
	if err := flatten(config, "", tree); err != nil {
		return fmt.Errorf("reading configuration %s: %w", path, err)
	}
	s.file, s.config = path, config
	return nil
}

func flatten(into map[string]any, prefix string, tree map[string]any) error {
	for name, value := range tree {
		full := strings.ToLower(name)
		if prefix != "" {
			full = prefix + "." + full
		}
		switch value := value.(type) {
		case map[string]any:
			if err := flatten(into, full, value); err != nil {
				return err
			}
		case []any:
			return fmt.Errorf("%s: lists are not a setting", full)
		default:
			into[full] = value
		}
	}
	return nil
}

// fileUsed is the configuration file that was read, or "" if there was none.
func (s *settings) fileUsed() string { return s.file }

func (s *settings) Set(key string, value any)        { s.overrides[key] = value }
func (s *settings) SetDefault(key string, value any) { s.defaults[key] = value }

// bindFlag makes a flag the source of key when it is given, and its default
// the fallback below the environment and the file.
func (s *settings) bindFlag(key string, f *pflag.Flag) { s.flags[key] = f }

func (s *settings) bindFlags(flags *pflag.FlagSet) {
	flags.VisitAll(func(f *pflag.Flag) { s.bindFlag(f.Name, f) })
}

// Get returns the value of key from the first source that has it, or nil.
func (s *settings) Get(key string) any {
	if v, ok := s.overrides[key]; ok {
		return v
	}
	f := s.flags[key]
	if f != nil && f.Changed {
		return flagValue(f, f.Value.String())
	}
	if v, ok := os.LookupEnv(envName(key)); ok && v != "" {
		return v
	}
	if v, ok := s.config[key]; ok {
		return v
	}
	if f != nil {
		return flagValue(f, f.DefValue)
	}
	return s.defaults[key]
}

func envName(key string) string {
	return "KPGO_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(key))
}

// flagValue types a flag's text by the flag's own type, so that the settings
// listing shows numbers and booleans as such.
func flagValue(f *pflag.Flag, text string) any {
	switch t := f.Value.Type(); {
	case t == "bool":
		if b, err := strconv.ParseBool(text); err == nil {
			return b
		}
	case strings.HasPrefix(t, "int"), strings.HasPrefix(t, "uint"):
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return json.Number(text)
		}
	}
	return text
}

func (s *settings) GetString(key string) string {
	switch v := s.Get(key).(type) {
	case nil:
		return ""
	case string:
		return v
	case time.Duration:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func (s *settings) GetBool(key string) bool {
	switch v := s.Get(key).(type) {
	case bool:
		return v
	case string:
		b, _ := strconv.ParseBool(v)
		return b
	default:
		return false
	}
}

func (s *settings) GetInt(key string) int {
	switch v := s.Get(key).(type) {
	case int:
		return v
	case json.Number:
		return parseInt(string(v))
	case string:
		return parseInt(v)
	default:
		return 0
	}
}

func (s *settings) GetFloat64(key string) float64 {
	switch v := s.Get(key).(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case json.Number:
		f, _ := strconv.ParseFloat(string(v), 64)
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f
	default:
		return 0
	}
}

func parseInt(s string) int {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 10, 0); err == nil {
		return int(n)
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int(f)
	}
	return 0
}

// GetDuration reads "15m" and the like. A bare number is in seconds, which is
// what anyone writing one in a configuration file means.
func (s *settings) GetDuration(key string) time.Duration {
	switch v := s.Get(key).(type) {
	case time.Duration:
		return v
	case json.Number:
		return seconds(string(v))
	case string:
		v = strings.TrimSpace(v)
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		return seconds(v)
	default:
		return 0
	}
}

func seconds(s string) time.Duration {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return time.Duration(f * float64(time.Second))
}

// keys lists every key any source knows of, sorted.
func (s *settings) keys() []string {
	set := map[string]bool{}
	for _, m := range []map[string]any{s.overrides, s.config, s.defaults} {
		for k := range m {
			set[k] = true
		}
	}
	for k := range s.flags {
		set[k] = true
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// all is every setting as the nested object the configuration file holds.
func (s *settings) all() map[string]any {
	tree := map[string]any{}
	for _, key := range s.keys() {
		node := tree
		parts := strings.Split(key, ".")
		for _, part := range parts[:len(parts)-1] {
			child, ok := node[part].(map[string]any)
			if !ok {
				child = map[string]any{}
				node[part] = child
			}
			node = child
		}
		value := s.Get(key)
		if d, ok := value.(time.Duration); ok {
			value = d.String()
		}
		node[parts[len(parts)-1]] = value
	}
	return tree
}
