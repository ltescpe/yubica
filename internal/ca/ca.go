// Package ca builds the x509 templates, CSRs and PEM artifacts used by yubica.
// None of these functions touch the YubiKey — they operate on a crypto.Signer,
// which may be a software key (leaf CSRs) or an on-card key (the CA).
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// PublicKeyString describes a public key's algorithm and size for display.
func PublicKeyString(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d-bit", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// RandomSerial returns a random, positive 128-bit certificate serial number.
func RandomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}

// SplitSANs classifies raw SAN strings into DNS names and IP addresses.
func SplitSANs(sans []string) (dns []string, ips []net.IP) {
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
		} else if s != "" {
			dns = append(dns, s)
		}
	}
	return dns, ips
}

// RootTemplate builds a self-signed root CA certificate template.
func RootTemplate(cn, org string, years int) (*x509.Certificate, error) {
	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	subject := pkix.Name{CommonName: cn}
	if org != "" {
		subject.Organization = []string{org}
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(years, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}, nil
}

// LeafTemplate builds a TLS server/client leaf certificate template.
func LeafTemplate(cn string, sans []string, days int) (*x509.Certificate, error) {
	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	dns, ips := SplitSANs(sans)
	now := time.Now()
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, days),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}, nil
}

// SelfSign creates a self-signed certificate from tmpl. pub is the CA public
// key and signer is the matching (on-card) private key.
func SelfSign(tmpl *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("create self-signed certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// SignLeaf creates a leaf certificate for pub, signed by caCert using caSigner.
func SignLeaf(tmpl, caCert *x509.Certificate, pub crypto.PublicKey, caSigner crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caSigner)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// GenerateKey creates a fresh software leaf private key. algo is "ecdsa"
// (P-256, the default) or "rsa" (2048-bit).
func GenerateKey(algo string) (crypto.Signer, error) {
	switch algo {
	case "", "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, fmt.Errorf("unknown key algorithm %q (want ecdsa or rsa)", algo)
	}
}

// CreateCSR builds a PKCS#10 certificate request for the given subject/SANs.
func CreateCSR(cn string, sans []string, key crypto.Signer) ([]byte, error) {
	dns, ips := SplitSANs(sans)
	tmpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: cn},
		DNSNames:    dns,
		IPAddresses: ips,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	return der, nil
}

// CertPEM returns the PEM encoding of a certificate.
func CertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// WriteCertPEM writes a certificate as a PEM file (world-readable).
func WriteCertPEM(path string, cert *x509.Certificate) error {
	return os.WriteFile(path, CertPEM(cert), 0o644)
}

// WriteCSRPEM writes a DER-encoded CSR as a PEM file.
func WriteCSRPEM(path string, der []byte) error {
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	return os.WriteFile(path, b, 0o644)
}

// WriteKeyPEM writes a private key as a PKCS#8 PEM file (owner-only).
func WriteKeyPEM(path string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return os.WriteFile(path, b, 0o600)
}

// ReadCertPEM reads and parses a PEM certificate file.
func ReadCertPEM(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	return x509.ParseCertificate(blk.Bytes)
}

// ReadCSRPEM reads, parses and verifies the self-signature of a PEM CSR file.
func ReadCSRPEM(path string) (*x509.CertificateRequest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature is invalid: %w", err)
	}
	return csr, nil
}
