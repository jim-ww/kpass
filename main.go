// Command kpgo is a KeePass database client.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jim/kpgo/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stdio := cli.IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
	if err := cli.Run(ctx, os.Args[1:], stdio, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "kpgo:", err)
		os.Exit(1)
	}
}
