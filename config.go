package main

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// configDir is where yubica caches the root CA certificate so that "sign" and
// "install" can find it without re-reading the card.
func configDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".yubica"
	}
	return filepath.Join(home, ".yubica")
}

// rootCAPath is the default cached location of the root CA certificate.
func rootCAPath() string { return filepath.Join(configDir(), "rootCA.pem") }

// parseSlot parses a PIV slot written in hex (e.g. "82", "9c"), as ykman prints it.
func parseSlot(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid slot %q (use hex like 82 or 9c): %w", s, err)
	}
	return uint32(n), nil
}

// defaultCN returns a sensible default CA Common Name based on the local user.
func defaultCN() string {
	name := "Local"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	return fmt.Sprintf("Local Dev %s CA", name)
}
