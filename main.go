// Command yubica is a development certificate authority whose root key lives on
// a YubiKey (PIV applet) and never leaves the hardware. It mirrors mkcert but
// keeps the CA private key non-exportable and signs on-card.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

// version is the build stamp, injected at build time via
// -ldflags "-X main.version=<value>" (see the Makefile and build workflow).
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "csr":
		err = cmdCSR(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "info":
		err = cmdInfo(os.Args[2:])
	case "export":
		err = cmdExport(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println(version)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return // the flag package already printed usage
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `yubica — a YubiKey-backed development certificate authority

Usage:
  yubica init    [flags]   Generate the root CA key + certificate on the YubiKey
  yubica csr     [flags]   Generate a leaf private key and CSR (no YubiKey needed)
  yubica sign    [flags]   Sign a CSR with the on-card CA key
  yubica info    [flags]   Show the key + certificate configuration of a slot
  yubica export  [flags]   Print the root CA certificate (PEM) to stdout or a file
  yubica install [flags]   Trust (or remove) the root CA in system/browser stores
  yubica version           Print the build version

Run "yubica <command> -h" for command-specific flags.
`)
}
