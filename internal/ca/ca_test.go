package ca

import (
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newCA builds an in-memory self-signed CA, standing in for the on-card key.
func newCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	tmpl, err := RootTemplate("Test CA", "Acme", 10)
	if err != nil {
		t.Fatalf("root template: %v", err)
	}
	cert, err := SelfSign(tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-sign: %v", err)
	}
	return cert, key
}

func TestRootTemplateIsCA(t *testing.T) {
	cert, _ := newCA(t)
	if !cert.IsCA {
		t.Error("root cert is not marked as CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("root cert missing CertSign key usage")
	}
	if cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		t.Error("root cert should have path length constraint of 0")
	}
	if got := cert.NotAfter.Year() - cert.NotBefore.Year(); got < 9 || got > 11 {
		t.Errorf("unexpected validity span: %d years", got)
	}
}

func TestSplitSANs(t *testing.T) {
	dns, ips := SplitSANs([]string{"example.test", "127.0.0.1", "::1", "sub.example.test", ""})
	if len(dns) != 2 || dns[0] != "example.test" || dns[1] != "sub.example.test" {
		t.Errorf("unexpected DNS names: %v", dns)
	}
	if len(ips) != 2 || !ips[0].Equal(net.ParseIP("127.0.0.1")) || !ips[1].Equal(net.ParseIP("::1")) {
		t.Errorf("unexpected IPs: %v", ips)
	}
}

// TestSignChain exercises the real flow: generate a leaf key + CSR, sign it with
// the CA, and verify the resulting chain and SANs.
func TestSignChain(t *testing.T) {
	caCert, caKey := newCA(t)

	leafKey, err := GenerateKey("ecdsa")
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	der, err := CreateCSR("example.test", []string{"example.test", "127.0.0.1"}, leafKey)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR self-signature invalid: %v", err)
	}

	tmpl, err := LeafTemplate(csr.Subject.CommonName, []string{"example.test", "127.0.0.1"}, 398)
	if err != nil {
		t.Fatalf("leaf template: %v", err)
	}
	leaf, err := SignLeaf(tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatalf("sign leaf: %v", err)
	}

	// Chain verification against the CA as the only root.
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		DNSName:     "example.test",
		CurrentTime: time.Now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("chain verification failed: %v", err)
	}

	if leaf.Issuer.CommonName != caCert.Subject.CommonName {
		t.Errorf("issuer = %q, want %q", leaf.Issuer.CommonName, caCert.Subject.CommonName)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("leaf missing IP SAN: %v", leaf.IPAddresses)
	}
	if span := leaf.NotAfter.Sub(leaf.NotBefore); span > 400*24*time.Hour {
		t.Errorf("leaf validity %v exceeds ~398 days", span)
	}
}

func TestPEMRoundTrip(t *testing.T) {
	dir := t.TempDir()
	caCert, _ := newCA(t)

	certPath := filepath.Join(dir, "ca.pem")
	if err := WriteCertPEM(certPath, caCert); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	got, err := ReadCertPEM(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if got.Subject.CommonName != caCert.Subject.CommonName {
		t.Errorf("round-trip CN = %q, want %q", got.Subject.CommonName, caCert.Subject.CommonName)
	}

	key, err := GenerateKey("rsa")
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	keyPath := filepath.Join(dir, "leaf.key")
	if err := WriteKeyPEM(keyPath, key); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if info, err := os.Stat(keyPath); err != nil {
		t.Fatalf("stat key: %v", err)
	} else if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key file mode = %o, want 600", perm)
	}

	der, err := CreateCSR("x.test", []string{"x.test"}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csrPath := filepath.Join(dir, "x.csr")
	if err := WriteCSRPEM(csrPath, der); err != nil {
		t.Fatalf("write CSR: %v", err)
	}
	if _, err := ReadCSRPEM(csrPath); err != nil {
		t.Fatalf("read CSR: %v", err)
	}

	// A truncated CSR body must fail signature verification, not panic.
	if err := WriteCSRPEM(csrPath, der[:len(der)-5]); err != nil {
		t.Fatalf("write bad CSR: %v", err)
	}
	if _, err := ReadCSRPEM(csrPath); err == nil {
		t.Error("expected corrupt CSR to be rejected")
	}
}
