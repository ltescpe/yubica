// Package trust installs (and removes) the yubica root CA in the operating-system
// and browser trust stores, mkcert-style. The system store is implemented for
// macOS (Security keychain) and Linux (ca-certificates / update-ca-trust);
// Firefox/Chrome NSS databases are handled best-effort via certutil on both.
package trust

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Install trusts the CA certificate at caPath (subject CN = caName) in the
// operating-system system store and any discoverable NSS databases.
func Install(caPath, caName string) error {
	switch runtime.GOOS {
	case "darwin":
		return installDarwin(caPath, caName)
	case "linux":
		return installLinux(caPath, caName)
	default:
		return fmt.Errorf("automatic install is only implemented for macOS and Linux; import %s into your trust store manually", caPath)
	}
}

// Uninstall removes the CA (by subject CN) from the operating-system system
// store and from any discoverable NSS databases.
func Uninstall(caName string) error {
	switch runtime.GOOS {
	case "darwin":
		return uninstallDarwin(caName)
	case "linux":
		return uninstallLinux(caName)
	default:
		return fmt.Errorf("automatic uninstall is only implemented for macOS and Linux")
	}
}

// --- macOS (Security keychain) ---

func installDarwin(caPath, caName string) error {
	fmt.Println("Adding the root CA to the macOS System keychain (sudo may prompt for your password)…")
	if err := run("sudo", "security", "add-trusted-cert", "-d",
		"-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", caPath); err != nil {
		return fmt.Errorf("add-trusted-cert failed: %w", err)
	}
	fmt.Println("✓ Trusted in the macOS System keychain")
	installNSS(caPath, caName)
	return nil
}

func uninstallDarwin(caName string) error {
	fmt.Println("Removing the root CA from the macOS System keychain (sudo may prompt)…")
	if err := run("sudo", "security", "delete-certificate", "-c", caName,
		"/Library/Keychains/System.keychain"); err != nil {
		return fmt.Errorf("delete-certificate failed: %w", err)
	}
	fmt.Println("✓ Removed from the macOS System keychain")
	uninstallNSS(caName)
	return nil
}

// --- Linux (ca-certificates / update-ca-trust) ---

// linuxStore describes a distro's system trust anchor directory and the command
// that rebuilds the consolidated bundle after files are added or removed.
type linuxStore struct {
	anchorDir  string   // where anchor certs live
	ext        string   // extension the update tool recognizes
	updateArgs []string // command (after "sudo") to refresh the bundle
}

// detectLinuxStore picks the trust store for the running distro, preferring the
// update tool that is actually installed, then falling back to directory checks.
func detectLinuxStore() (linuxStore, error) {
	debian := linuxStore{"/usr/local/share/ca-certificates", "crt", []string{"update-ca-certificates"}}
	redhat := linuxStore{"/etc/pki/ca-trust/source/anchors", "pem", []string{"update-ca-trust", "extract"}}

	if _, err := exec.LookPath("update-ca-certificates"); err == nil {
		return debian, nil
	}
	if _, err := exec.LookPath("update-ca-trust"); err == nil {
		return redhat, nil
	}
	if isDir(debian.anchorDir) {
		return debian, nil
	}
	if isDir(redhat.anchorDir) {
		return redhat, nil
	}
	return linuxStore{}, fmt.Errorf("no supported system trust store found (need update-ca-certificates or update-ca-trust)")
}

func installLinux(caPath, caName string) error {
	store, err := detectLinuxStore()
	if err != nil {
		return err
	}
	dst := filepath.Join(store.anchorDir, slugFilename(caName)+"."+store.ext)
	fmt.Printf("Installing the root CA into %s (sudo may prompt for your password)…\n", store.anchorDir)
	if err := run("sudo", "cp", caPath, dst); err != nil {
		return fmt.Errorf("copy CA cert to %s failed: %w", dst, err)
	}
	if err := run("sudo", store.updateArgs...); err != nil {
		return fmt.Errorf("%s failed: %w", store.updateArgs[0], err)
	}
	fmt.Printf("✓ Trusted in the system trust store (%s)\n", dst)
	installNSS(caPath, caName)
	return nil
}

func uninstallLinux(caName string) error {
	store, err := detectLinuxStore()
	if err != nil {
		return err
	}
	dst := filepath.Join(store.anchorDir, slugFilename(caName)+"."+store.ext)
	fmt.Printf("Removing the root CA from %s (sudo may prompt)…\n", store.anchorDir)
	if err := run("sudo", "rm", "-f", dst); err != nil {
		return fmt.Errorf("remove %s failed: %w", dst, err)
	}
	if err := run("sudo", store.updateArgs...); err != nil {
		return fmt.Errorf("%s failed: %w", store.updateArgs[0], err)
	}
	fmt.Println("✓ Removed from the system trust store")
	uninstallNSS(caName)
	return nil
}

// slugFilename turns a certificate Common Name into a safe filename base (no
// extension): non-alphanumeric runs collapse to a single dash, and empty input
// falls back to "rootCA". It mirrors certFilename in the main package.
func slugFilename(cn string) string {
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
	return name
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// --- NSS (Firefox/Chrome), cross-platform via certutil ---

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
		_ = run(certutil, "-D", "-d", "sql:"+db, "-n", caName)
	}
}

// nssProfiles returns directories containing an NSS cert9.db — Firefox profiles
// (macOS and Linux) plus the shared Chrome/Chromium NSS database on Linux.
func nssProfiles() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	globs := []string{
		filepath.Join(home, "Library/Application Support/Firefox/Profiles/*"),
		filepath.Join(home, ".mozilla/firefox/*"),
		filepath.Join(home, ".pki/nssdb"), // Chrome/Chromium on Linux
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
