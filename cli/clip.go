package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/jim/kpass/clipboard"
)

// copy puts a value on the clipboard and arranges for it to be cleared after
// KPASS_CLIP_TIME. It returns at once, as pass does: the clearing is left to a
// copy of this program running on its own.
func (r *runner) copy(value, description string) error {
	if r.remote != nil {
		_, err := r.remote.call(frame{T: frameCopy, Data: []byte(value), Text: description})
		return err
	}
	wait, err := r.envDuration("CLIP_TIME", 45*time.Second)
	if err != nil {
		return err
	}
	if err := clipboard.Copy(r.ctx, value); err != nil {
		return err
	}
	if wait <= 0 {
		fmt.Fprintf(r.io.Err, "Copied the %s to the clipboard.\n", description)
		return nil
	}

	self, err := os.Executable()
	if err == nil {
		clearer := exec.Command(self, clearClipboardName, strconv.Itoa(int(wait.Seconds())))
		detach(clearer)
		err = clearer.Start()
	}
	if err != nil {
		return fmt.Errorf("copied the %s, but cannot arrange for it to be cleared: %w", description, err)
	}
	fmt.Fprintf(r.io.Err, "Copied the %s to the clipboard. Clearing in %s.\n", description, wait)
	return nil
}

const clearClipboardName = "__clear-clipboard"

// clearClipboardCmd is what copy leaves running. It is not listed in help.
var clearClipboardCmd = &command{
	local: true,
	name:  clearClipboardName,
	args:  "<seconds>",
	run: func(r *runner, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("usage: kpass %s <seconds>", clearClipboardName)
		}
		seconds, err := strconv.Atoi(args[0])
		if err != nil {
			return err
		}
		select {
		case <-time.After(time.Duration(seconds) * time.Second):
		case <-r.ctx.Done():
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return clipboard.Clear(ctx)
	},
}
