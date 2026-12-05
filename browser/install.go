package browser

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
)

// HostName is what the extension asks the browser to launch. It is KeePassXC's
// name because the extension has it compiled in.
const HostName = "org.keepassxc.keepassxc_browser"

// The extension's identity in each browser, which the manifest has to name so
// that only it can talk to the host.
const (
	firefoxExtension = "keepassxc-browser@keepassxc.org"
	chromeExtension  = "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/"
	edgeExtension    = "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/"
)

// Browser is one browser the integration can be installed for.
type Browser struct {
	// Name is what the user calls it.
	Name string
	// Key is what they type on the command line.
	Key string
	// firefoxStyle browsers list allowed extensions rather than origins.
	firefoxStyle bool
	// dirs are the manifest directories to try, relative to the user's home,
	// in order of preference.
	dirs map[string][]string
}

// Browsers lists the browsers that can be set up, in a stable order.
func Browsers() []Browser {
	return []Browser{
		{
			Name: "Firefox", Key: "firefox", firefoxStyle: true,
			dirs: map[string][]string{
				"linux":   {".mozilla/native-messaging-hosts"},
				"darwin":  {"Library/Application Support/Mozilla/NativeMessagingHosts"},
				"windows": {"AppData/Roaming/Mozilla/NativeMessagingHosts"},
			},
		},
		{
			Name: "LibreWolf", Key: "librewolf", firefoxStyle: true,
			dirs: map[string][]string{
				"linux": {".librewolf/native-messaging-hosts"},
			},
		},
		{
			Name: "Chrome", Key: "chrome",
			dirs: map[string][]string{
				"linux":   {".config/google-chrome/NativeMessagingHosts"},
				"darwin":  {"Library/Application Support/Google/Chrome/NativeMessagingHosts"},
				"windows": {"AppData/Local/Google/Chrome/User Data/NativeMessagingHosts"},
			},
		},
		{
			Name: "Chromium", Key: "chromium",
			dirs: map[string][]string{
				"linux":   {".config/chromium/NativeMessagingHosts"},
				"darwin":  {"Library/Application Support/Chromium/NativeMessagingHosts"},
				"windows": {"AppData/Local/Chromium/User Data/NativeMessagingHosts"},
			},
		},
		{
			Name: "Brave", Key: "brave",
			dirs: map[string][]string{
				"linux":   {".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"},
				"darwin":  {"Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"},
				"windows": {"AppData/Local/BraveSoftware/Brave-Browser/User Data/NativeMessagingHosts"},
			},
		},
		{
			Name: "Vivaldi", Key: "vivaldi",
			dirs: map[string][]string{
				"linux":   {".config/vivaldi/NativeMessagingHosts"},
				"darwin":  {"Library/Application Support/Vivaldi/NativeMessagingHosts"},
				"windows": {"AppData/Local/Vivaldi/User Data/NativeMessagingHosts"},
			},
		},
		{
			Name: "Edge", Key: "edge",
			dirs: map[string][]string{
				"linux":   {".config/microsoft-edge/NativeMessagingHosts"},
				"darwin":  {"Library/Application Support/Microsoft Edge/NativeMessagingHosts"},
				"windows": {"AppData/Local/Microsoft/Edge/User Data/NativeMessagingHosts"},
			},
		},
	}
}

// BrowserByKey finds a browser by the name typed on the command line.
func BrowserByKey(key string) (Browser, bool) {
	i := slices.IndexFunc(Browsers(), func(b Browser) bool { return b.Key == key })
	if i < 0 {
		return Browser{}, false
	}
	return Browsers()[i], true
}

// ManifestPath is where this browser looks for the host's manifest, and whether
// this platform is one it is known for.
func (b Browser) ManifestPath(home string) (string, bool) {
	dirs, ok := b.dirs[runtime.GOOS]
	if !ok || len(dirs) == 0 {
		return "", false
	}
	return filepath.Join(home, filepath.FromSlash(dirs[0]), HostName+".json"), true
}

// Installed reports whether a manifest is in place and what it points at.
func (b Browser) Installed(home string) (string, bool) {
	path, ok := b.ManifestPath(home)
	if !ok {
		return "", false
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return path, true
	}
	return m.Path, true
}

// manifest is the file a browser reads to learn how to start the host.
type manifest struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Path              string   `json:"path"`
	Type              string   `json:"type"`
	AllowedExtensions []string `json:"allowed_extensions,omitempty"`
	AllowedOrigins    []string `json:"allowed_origins,omitempty"`
}

// Install writes the manifest for a browser, pointing it at the given launcher.
func (b Browser) Install(home, launcher string) (string, error) {
	path, ok := b.ManifestPath(home)
	if !ok {
		return "", fmt.Errorf("%s integration is not supported on %s", b.Name, runtime.GOOS)
	}

	m := manifest{
		Name:        HostName,
		Description: "KeePassXC browser integration, served by kpass",
		Path:        launcher,
		Type:        "stdio",
	}
	if b.firefoxStyle {
		m.AllowedExtensions = []string{firefoxExtension}
	} else {
		m.AllowedOrigins = []string{chromeExtension, edgeExtension}
	}

	data, err := json.MarshalIndent(m, "", "    ")
	if err != nil {
		return "", fmt.Errorf("building the manifest: %w", err)
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	return path, nil
}

// Uninstall removes the manifest, reporting whether there was one.
func (b Browser) Uninstall(home string) (string, bool, error) {
	path, ok := b.ManifestPath(home)
	if !ok {
		return "", false, nil
	}

	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return path, false, nil
		}
		return path, false, fmt.Errorf("removing %s: %w", path, err)
	}
	return path, true, nil
}

// WriteLauncher writes the small script a browser starts, which runs the proxy.
//
// A manifest can only name an executable, with no arguments, so something has
// to stand between the browser and "kpass proxy". A script keeps that visible
// and needs no symbolic links or privileges.
func WriteLauncher(dir, executable string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("creating %s: %w", dir, err)
	}

	name, content := launcherFor(executable)
	path := filepath.Join(dir, name)

	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	return path, nil
}

func launcherFor(executable string) (name, content string) {
	if runtime.GOOS == "windows" {
		return "kpass-proxy.bat", fmt.Sprintf("@echo off\r\n\"%s\" proxy %%*\r\n", executable)
	}
	return "kpass-proxy", fmt.Sprintf("#!/bin/sh\n# Started by the browser to reach the kpass agent.\nexec %q proxy \"$@\"\n", executable)
}
