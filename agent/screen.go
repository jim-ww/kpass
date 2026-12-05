package agent

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
)

// The D-Bus signals that mean the user has stepped away, as KeePassXC listens
// for them: a screen saver or locker turning on, logind locking the session,
// and the machine about to suspend.
var (
	sessionSignals = []string{
		"type='signal',interface='org.freedesktop.ScreenSaver',member='ActiveChanged'",
		"type='signal',interface='org.gnome.ScreenSaver',member='ActiveChanged'",
	}
	systemSignals = []string{
		"type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Session',member='Lock'",
		"type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
	}
)

// watchScreen locks the agent when the screen locks or the machine sleeps.
//
// It reads dbus-monitor rather than speak D-Bus itself. Without dbus-monitor,
// or without a bus to watch, it does nothing: the idle timeout still applies.
func (s *Server) watchScreen(ctx context.Context) {
	if _, err := exec.LookPath("dbus-monitor"); err != nil {
		s.log().Info("no dbus-monitor; the agent will not lock with the screen")
		return
	}
	go s.watchBus(ctx, "--session", sessionSignals)
	go s.watchBus(ctx, "--system", systemSignals)
}

func (s *Server) watchBus(ctx context.Context, bus string, rules []string) {
	c := exec.CommandContext(ctx, "dbus-monitor", append([]string{bus}, rules...)...)
	out, err := c.StdoutPipe()
	if err != nil {
		return
	}
	if err := c.Start(); err != nil {
		s.log().Debug("not watching D-Bus", "bus", bus, "err", err)
		return
	}
	defer c.Wait()

	// Each message is a header line naming the member, then its arguments
	// indented beneath it.
	member := ""
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		line := lines.Text()
		if strings.HasPrefix(line, "signal ") {
			member = ""
			if _, rest, ok := strings.Cut(line, "member="); ok {
				member, _, _ = strings.Cut(rest, " ")
			}
			if member == "Lock" {
				s.lockAway("session locked")
			}
			continue
		}
		if strings.TrimSpace(line) == "boolean true" {
			switch member {
			case "ActiveChanged":
				s.lockAway("screen locked")
			case "PrepareForSleep":
				s.lockAway("going to sleep")
			}
		}
	}
	if ctx.Err() == nil {
		s.log().Debug("stopped watching D-Bus", "bus", bus)
	}
}
