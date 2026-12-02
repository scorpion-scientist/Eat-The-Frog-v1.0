// focus-agent is the Windows enrollment, service and recovery entry point.
// Pairing secrets are read from stdin so they never appear in process listings.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/scorpion-scientist/Eat-The-Frog-v1.0/desktop-agent/internal/agent"
	"github.com/scorpion-scientist/Eat-The-Frog-v1.0/desktop-agent/internal/platform"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: focus-agent enroll|run|watchdog|recover [options]")
		os.Exit(2)
	}
	command := os.Args[1]
	flags := flag.NewFlagSet(command, flag.ExitOnError)
	defaultDir := filepath.Join(os.Getenv("ProgramData"), "EatTheFrog")
	dir := flags.String("state-dir", defaultDir, "ACL-protected state directory")
	base := flags.String("api", "https://localhost", "API origin (HTTPS, or loopback development HTTP)")
	name := flags.String("name", "Windows PC", "device display name")
	_ = flags.Parse(os.Args[2:])
	platform.ListenForInterrupt()
	var err error
	switch command {
	case "enroll":
		fmt.Fprintln(os.Stderr, "Paste the one-time pairing token, then press Enter:")
		token, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		err = agent.Enroll(*base, *name, strings.TrimSpace(token), *dir)
	case "run":
		err = platform.RunService("EatTheFrog", func() error { return agent.Run(*dir) })
	case "watchdog":
		err = platform.RunService("EatTheFrogRecovery", func() error { return agent.Watchdog(*dir) })
	case "recover":
		_, err = platform.DNS("restore", *dir)
	default:
		err = fmt.Errorf("unknown command: %s", command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
