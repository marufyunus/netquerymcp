// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Command netquerymcp lets AI agents test network services.
package main

import (
	_ "embed"
	"os"
	"strings"

	"github.com/marufyunus/netquerymcp/internal/cli"
)

//go:embed VERSION
var version string

func main() {
	os.Exit(cli.Main(os.Args[1:], strings.TrimSpace(version), os.Stdin, os.Stdout, os.Stderr))
}
