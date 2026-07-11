package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"yubica/internal/ca"
	"yubica/internal/yk"
)

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	csrPath := fs.String("csr", "", "path to the CSR to sign (required)")
	out := fs.String("out", "", "path to write the signed leaf certificate (default: derived from --csr, e.g. idm.csr.pem -> idm.crt)")
	slotStr := fs.String("slot", "82", "PIV slot holding the CA key, in hex")
	caCertPath := fs.String("ca-cert", "", "CA certificate PEM (default: cached, then on-card)")
	days := fs.Int("days", 398, "leaf validity in days (Safari/Chrome reject > 398 for local certs)")
	var sans stringList
	fs.Var(&sans, "san", "override the CSR's subject alternative names; repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *csrPath == "" {
		return fmt.Errorf("--csr is required")
	}
	if *out == "" {
		*out = deriveCertPath(*csrPath)
	}

	slotN, err := parseSlot(*slotStr)
	if err != nil {
		return err
	}
	slot, err := yk.ResolveSlot(slotN)
	if err != nil {
		return err
	}

	csr, err := ca.ReadCSRPEM(*csrPath)
	if err != nil {
		return err
	}

	card, err := yk.Open()
	if err != nil {
		return err
	}
	defer func() { _ = card.Close() }()

	caCert, err := loadCACert(*caCertPath, card, slot)
	if err != nil {
		return err
	}

	pin, err := card.PromptPIN()
	if err != nil {
		return err
	}
	signer, err := card.Signer(slot, caCert.PublicKey, pin)
	if err != nil {
		return err
	}

	leafSANs := []string(sans)
	if len(leafSANs) == 0 {
		leafSANs = csrSANs(csr)
	}
	tmpl, err := ca.LeafTemplate(csr.Subject.CommonName, leafSANs, *days)
	if err != nil {
		return err
	}
	tmpl.Subject = csr.Subject

	fmt.Println("Signing on the YubiKey (touch if prompted)…")
	leaf, err := ca.SignLeaf(tmpl, caCert, csr.PublicKey, signer)
	if err != nil {
		return err
	}
	if err := ca.WriteCertPEM(*out, leaf); err != nil {
		return err
	}

	fmt.Printf("✓ Signed leaf certificate\n")
	fmt.Printf("  Subject:  %s\n", leaf.Subject.CommonName)
	fmt.Printf("  Issuer:   %s\n", leaf.Issuer.CommonName)
	fmt.Printf("  Expires:  %s\n", leaf.NotAfter.Format("2006-01-02"))
	fmt.Printf("  Cert:     %s\n", *out)
	return nil
}

// loadCACert resolves the CA certificate: explicit path, then the cached
// rootCA.pem, then the certificate stored in the card slot.
func loadCACert(path string, card *yk.Card, slot piv.Slot) (*x509.Certificate, error) {
	if path != "" {
		return ca.ReadCertPEM(path)
	}
	if _, err := os.Stat(rootCAPath()); err == nil {
		return ca.ReadCertPEM(rootCAPath())
	}
	return card.Certificate(slot)
}

// deriveCertPath turns a CSR path into a sibling certificate path, e.g.
// "idm.csr.pem" -> "idm.crt" and "path/to/leaf.csr" -> "path/to/leaf.crt".
func deriveCertPath(csrPath string) string {
	p := strings.TrimSuffix(csrPath, ".pem")
	trimmed := strings.TrimSuffix(p, ".csr")
	trimmed = strings.TrimSuffix(trimmed, ".req")
	if trimmed == p {
		// No .csr/.req marker; just drop the final extension, if any.
		trimmed = strings.TrimSuffix(p, filepath.Ext(p))
	}
	return trimmed + ".crt"
}

// csrSANs flattens a CSR's DNS names and IP addresses into a single list.
func csrSANs(csr *x509.CertificateRequest) []string {
	sans := append([]string{}, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		sans = append(sans, ip.String())
	}
	return sans
}
