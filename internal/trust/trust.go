// Package trust installs (and removes) the yubica root CA in the operating-system
// and browser trust stores, mkcert-style. Only macOS is implemented for the
// system store; Firefox/Chrome NSS databases are handled best-effort via certutil.
package trust

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Install trusts the CA certificate at caPath (subject CN = caName) in the
// macOS System keychain and any discoverable NSS databases.
func Install(caPath, caName string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("automatic install is only implemented for macOS; import %s into your trust store manually", caPath)
	}
	fmt.Println("Adding the root CA to the macOS System keychain (sudo may prompt for your password)…")
	if err := run("sudo", "security", "add-trusted-cert", "-d",
		"-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", caPath); err != nil {
		return fmt.Errorf("add-trusted-cert failed: %w", err)
	}
	fmt.Println("✓ Trusted in the macOS System keychain")
	installNSS(caPath, caName)
	return nil
}

// Uninstall removes the CA (by subject CN) from the macOS System keychain and
// from any discoverable NSS databases.
func Uninstall(caName string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("automatic uninstall is only implemented for macOS")
	}
	fmt.Println("Removing the root CA from the macOS System keychain (sudo may prompt)…")
	if err := run("sudo", "security", "delete-certificate", "-c", caName,
		"/Library/Keychains/System.keychain"); err != nil {
		return fmt.Errorf("delete-certificate failed: %w", err)
	}
	fmt.Println("✓ Removed from the macOS System keychain")
	uninstallNSS(caName)
	return nil
}

// installNSS adds the CA to every Firefox/Chrome NSS profile found. It is
// best-effort: if certutil is missing or a profile errors, it is skipped.
func installNSS(caPath, caName string) {
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		return
	}
	for _, db := range nssProfiles() {
		if run(certutil, "-A", "-d", "sql:"+db, "-t", "C,,", "-n", caName, "-i", caPath) == nil {
			fmt.Printf("✓ Trusted in NSS profile %s\n", db)
		}
	}
}

func uninstallNSS(caName string) {
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		return
	}
	for _, db := range nssProfiles() {
		run(certutil, "-D", "-d", "sql:"+db, "-n", caName)
	}
}

// nssProfiles returns directories containing an NSS cert9.db.
func nssProfiles() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	globs := []string{
		filepath.Join(home, "Library/Application Support/Firefox/Profiles/*"),
		filepath.Join(home, ".mozilla/firefox/*"),
	}
	var dbs []string
	for _, g := range globs {
		matches, _ := filepath.Glob(g)
		for _, m := range matches {
			if _, err := os.Stat(filepath.Join(m, "cert9.db")); err == nil {
				dbs = append(dbs, m)
			}
		}
	}
	return dbs
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
