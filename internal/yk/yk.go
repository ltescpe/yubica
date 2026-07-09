// Package yk wraps the go-piv/piv-go YubiKey PIV applet with the small surface
// yubica needs: opening the card, resolving a slot, PIN entry, fetching the
// (possibly PIN-protected) management key, and exposing an on-card crypto.Signer.
package yk

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/term"
)

// Card is an open YubiKey PIV session with a cached, verified PIN.
type Card struct {
	yk  *piv.YubiKey
	pin string
}

// Open finds and opens the first connected YubiKey.
func Open() (*Card, error) {
	cards, err := piv.Cards()
	if err != nil {
		return nil, fmt.Errorf("list smart cards: %w", err)
	}
	var name string
	for _, c := range cards {
		if strings.Contains(strings.ToLower(c), "yubikey") {
			name = c
			break
		}
	}
	if name == "" {
		return nil, errors.New("no YubiKey found (is it plugged in?)")
	}
	y, err := piv.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open YubiKey: %w", err)
	}
	return &Card{yk: y}, nil
}

// Close releases the card connection.
func (c *Card) Close() error { return c.yk.Close() }

// ResolveSlot maps a PIV slot number to a piv.Slot. It accepts the four named
// slots (0x9a, 0x9c, 0x9d, 0x9e) and the retired key-management slots 0x82-0x95.
func ResolveSlot(n uint32) (piv.Slot, error) {
	switch n {
	case 0x9a:
		return piv.SlotAuthentication, nil
	case 0x9c:
		return piv.SlotSignature, nil
	case 0x9d:
		return piv.SlotKeyManagement, nil
	case 0x9e:
		return piv.SlotCardAuthentication, nil
	}
	if slot, ok := piv.RetiredKeyManagementSlot(n); ok {
		return slot, nil
	}
	return piv.Slot{}, fmt.Errorf("invalid PIV slot 0x%02x (use 82-95, or 9a/9c/9d/9e)", n)
}

// PromptPIN reads the PIV PIN from the terminal without echo, verifies it once,
// and caches it for the lifetime of the Card.
func (c *Card) PromptPIN() (string, error) {
	if c.pin != "" {
		return c.pin, nil
	}
	fmt.Fprint(os.Stderr, "Enter YubiKey PIV PIN: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read PIN: %w", err)
	}
	pin := strings.TrimSpace(string(b))
	if pin == "" {
		return "", errors.New("empty PIN")
	}
	if err := c.yk.VerifyPIN(pin); err != nil {
		return "", fmt.Errorf("PIN verification failed: %w", err)
	}
	c.pin = pin
	return pin, nil
}

// ManagementKey returns the card's management key. On cards where the key is
// stored on-card protected by the PIN (the common ykman default), it is read
// from metadata; otherwise it falls back to the PIV default management key.
func (c *Card) ManagementKey(pin string) ([]byte, error) {
	md, err := c.yk.Metadata(pin)
	if err == nil && md.ManagementKey != nil {
		return *md.ManagementKey, nil
	}
	return piv.DefaultManagementKey, nil
}

// SlotOccupied reports whether the slot already holds a private key.
func (c *Card) SlotOccupied(slot piv.Slot) bool {
	_, err := c.yk.KeyInfo(slot)
	return err == nil
}

// GenerateRSA2048 generates a new RSA-2048 key in the slot. touch controls
// whether a physical touch is required for each signing operation.
func (c *Card) GenerateRSA2048(mgmt []byte, slot piv.Slot, touch bool) (crypto.PublicKey, error) {
	tp := piv.TouchPolicyNever
	if touch {
		tp = piv.TouchPolicyAlways
	}
	pub, err := c.yk.GenerateKey(mgmt, slot, piv.Key{
		Algorithm:   piv.AlgorithmRSA2048,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: tp,
	})
	if err != nil {
		return nil, fmt.Errorf("generate key in slot: %w", err)
	}
	return pub, nil
}

// Signer returns an on-card crypto.Signer for the slot. pub must be the slot's
// public key (from generation or from the stored certificate).
func (c *Card) Signer(slot piv.Slot, pub crypto.PublicKey, pin string) (crypto.Signer, error) {
	priv, err := c.yk.PrivateKey(slot, pub, piv.KeyAuth{PIN: pin})
	if err != nil {
		return nil, fmt.Errorf("load on-card private key: %w", err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.New("on-card key does not implement crypto.Signer")
	}
	return signer, nil
}

// SetCertificate stores cert in the slot alongside its key.
func (c *Card) SetCertificate(mgmt []byte, slot piv.Slot, cert *x509.Certificate) error {
	if err := c.yk.SetCertificate(mgmt, slot, cert); err != nil {
		return fmt.Errorf("store certificate on card: %w", err)
	}
	return nil
}

// Certificate returns the certificate stored in the slot, if any.
func (c *Card) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	return c.yk.Certificate(slot)
}

// SlotName returns a human-friendly name for a PIV slot number.
func SlotName(n uint32) string {
	switch n {
	case 0x9a:
		return "AUTHENTICATION"
	case 0x9c:
		return "SIGNATURE"
	case 0x9d:
		return "KEY MANAGEMENT"
	case 0x9e:
		return "CARD AUTHENTICATION"
	}
	if n >= 0x82 && n <= 0x95 {
		return fmt.Sprintf("RETIRED%d", n-0x81)
	}
	return "UNKNOWN"
}

// KeyInfo returns the key configuration in the slot and whether a key is present.
func (c *Card) KeyInfo(slot piv.Slot) (piv.KeyInfo, bool) {
	ki, err := c.yk.KeyInfo(slot)
	if err != nil {
		return piv.KeyInfo{}, false
	}
	return ki, true
}

// Serial returns the YubiKey's serial number.
func (c *Card) Serial() (uint32, error) { return c.yk.Serial() }

// Version returns the YubiKey firmware version as "major.minor.patch".
func (c *Card) Version() string {
	v := c.yk.Version()
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// AlgorithmString renders a piv.Algorithm for display.
func AlgorithmString(a piv.Algorithm) string {
	switch a {
	case piv.AlgorithmEC256:
		return "ECCP256"
	case piv.AlgorithmEC384:
		return "ECCP384"
	case piv.AlgorithmEd25519:
		return "Ed25519"
	case piv.AlgorithmRSA1024:
		return "RSA1024"
	case piv.AlgorithmRSA2048:
		return "RSA2048"
	case piv.AlgorithmRSA3072:
		return "RSA3072"
	case piv.AlgorithmRSA4096:
		return "RSA4096"
	case piv.AlgorithmX25519:
		return "X25519"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

// PINPolicyString renders a piv.PINPolicy for display.
func PINPolicyString(p piv.PINPolicy) string {
	switch p {
	case piv.PINPolicyNever:
		return "never"
	case piv.PINPolicyOnce:
		return "once"
	case piv.PINPolicyAlways:
		return "always"
	case piv.PINPolicyMatchOnce:
		return "match-once (bio)"
	case piv.PINPolicyMatchAlways:
		return "match-always (bio)"
	default:
		return fmt.Sprintf("unknown(%d)", p)
	}
}

// TouchPolicyString renders a piv.TouchPolicy for display.
func TouchPolicyString(t piv.TouchPolicy) string {
	switch t {
	case piv.TouchPolicyNever:
		return "never"
	case piv.TouchPolicyAlways:
		return "always"
	case piv.TouchPolicyCached:
		return "cached"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// OriginString renders a piv.Origin for display.
func OriginString(o piv.Origin) string {
	switch o {
	case piv.OriginGenerated:
		return "generated on-card"
	case piv.OriginImported:
		return "imported"
	default:
		return fmt.Sprintf("unknown(%d)", o)
	}
}
