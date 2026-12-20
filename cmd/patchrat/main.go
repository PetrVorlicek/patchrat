// Command patchrat tells you what you need to patch. See "patchrat --help".
package main

import (
	"os"

	"github.com/PetrVorlicek/patchrat/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
