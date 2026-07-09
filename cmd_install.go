package main

import (
	"flag"
	"fmt"
	"os"

	"yubica/internal/ca"
	"yubica/internal/trust"
)

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	caCertPath := fs.String("ca-cert", "", "CA certificate PEM to trust (default: cached rootCA.pem)")
	uninstall := fs.Bool("uninstall", false, "remove the CA from the trust stores instead")
	if err := fs.Parse(args); err != nil {
		return err
	}

	path := *caCertPath
	if path == "" {
		path = rootCAPath()
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("CA certificate not found at %s (run \"yubica init\" first, or pass --ca-cert): %w", path, err)
	}
	cert, err := ca.ReadCertPEM(path)
	if err != nil {
		return err
	}
	name := cert.Subject.CommonName
	if name == "" {
		return fmt.Errorf("CA certificate has no Common Name; cannot identify it in the trust store")
	}

	if *uninstall {
		return trust.Uninstall(name)
	}
	return trust.Install(path, name)
}
