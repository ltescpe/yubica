package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"yubica/internal/ca"
	"yubica/internal/yk"
)

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	slotStr := fs.String("slot", "82", "PIV slot to read the CA cert from, in hex")
	out := fs.String("out", "", "write here; a directory (or \".\") saves <CN>.crt inside it; empty = stdout")
	fromCard := fs.Bool("from-card", false, "read from the YubiKey slot instead of the cached rootCA.pem")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cert, src, err := loadRootCA(*fromCard, *slotStr)
	if err != nil {
		return err
	}

	if *out == "" {
		// Keep stdout clean for piping (e.g. `yubica export | sudo tee ...`).
		_, err := os.Stdout.Write(ca.CertPEM(cert))
		return err
	}

	dest := *out
	if isDir(dest) {
		// Default the filename to the CA's Common Name.
		dest = filepath.Join(dest, certFilename(cert.Subject.CommonName))
	}
	if err := ca.WriteCertPEM(dest, cert); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "✓ Exported root CA (%s) from %s\n", cert.Subject.CommonName, src)
	fmt.Fprintf(os.Stderr, "  %s\n", dest)
	return nil
}

// isDir reports whether p refers to a directory, treating a trailing path
// separator as a directory even if it does not exist yet.
func isDir(p string) bool {
	if strings.HasSuffix(p, string(os.PathSeparator)) {
		return true
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// certFilename turns a certificate Common Name into a safe "<name>.crt" filename.
func certFilename(cn string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range cn {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	name := strings.Trim(b.String(), "-.")
	if name == "" {
		name = "rootCA"
	}
	return name + ".crt"
}

// loadRootCA resolves the root CA certificate for export: the cached rootCA.pem
// by default, falling back to (or, with fromCard, forced to) the card slot.
func loadRootCA(fromCard bool, slotStr string) (cert *x509.Certificate, source string, err error) {
	if !fromCard {
		if _, statErr := os.Stat(rootCAPath()); statErr == nil {
			cert, err = ca.ReadCertPEM(rootCAPath())
			return cert, "cache " + rootCAPath(), err
		}
	}

	slotN, err := parseSlot(slotStr)
	if err != nil {
		return nil, "", err
	}
	slot, err := yk.ResolveSlot(slotN)
	if err != nil {
		return nil, "", err
	}
	card, err := yk.Open()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = card.Close() }()

	cert, err = card.Certificate(slot)
	if err != nil {
		return nil, "", fmt.Errorf("read CA cert from slot %s (run \"yubica init\" first?): %w", slotStr, err)
	}
	return cert, "slot " + slotStr, nil
}
