package main

import (
	"flag"
	"fmt"
	"os"

	"yubica/internal/ca"
	"yubica/internal/yk"
)

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	slotStr := fs.String("slot", "82", "PIV slot for the CA key, in hex (82-95, or 9a/9c/9d/9e)")
	cn := fs.String("cn", defaultCN(), "CA certificate Common Name")
	org := fs.String("org", "", "CA certificate Organization")
	years := fs.Int("years", 10, "CA validity in years")
	noTouch := fs.Bool("no-touch", false, "do not require a YubiKey touch to use the CA key")
	out := fs.String("out", "", "additional path to write the CA certificate PEM")
	force := fs.Bool("force", false, "overwrite an existing key in the slot")
	if err := fs.Parse(args); err != nil {
		return err
	}
	touch := !*noTouch

	slotN, err := parseSlot(*slotStr)
	if err != nil {
		return err
	}
	slot, err := yk.ResolveSlot(slotN)
	if err != nil {
		return err
	}

	card, err := yk.Open()
	if err != nil {
		return err
	}
	defer func() { _ = card.Close() }()

	pin, err := card.PromptPIN()
	if err != nil {
		return err
	}

	if !*force && card.SlotOccupied(slot) {
		return fmt.Errorf("slot %s already contains a key; use --force to overwrite", *slotStr)
	}

	mgmt, err := card.ManagementKey(pin)
	if err != nil {
		return err
	}

	fmt.Println("Generating RSA-2048 CA key on the YubiKey…")
	pub, err := card.GenerateRSA2048(mgmt, slot, touch)
	if err != nil {
		return err
	}

	tmpl, err := ca.RootTemplate(*cn, *org, *years)
	if err != nil {
		return err
	}
	signer, err := card.Signer(slot, pub, pin)
	if err != nil {
		return err
	}
	if touch {
		fmt.Println("Touch the YubiKey now to self-sign the CA certificate…")
	}
	cert, err := ca.SelfSign(tmpl, pub, signer)
	if err != nil {
		return err
	}

	if err := card.SetCertificate(mgmt, slot, cert); err != nil {
		return err
	}

	if err := os.MkdirAll(configDir(), 0o755); err != nil {
		return err
	}
	if err := ca.WriteCertPEM(rootCAPath(), cert); err != nil {
		return err
	}
	if *out != "" && *out != rootCAPath() {
		if err := ca.WriteCertPEM(*out, cert); err != nil {
			return err
		}
	}

	fmt.Printf("✓ Root CA created in slot %s\n", *slotStr)
	fmt.Printf("  Subject:  %s\n", cert.Subject.CommonName)
	fmt.Printf("  Serial:   %x\n", cert.SerialNumber)
	fmt.Printf("  Expires:  %s\n", cert.NotAfter.Format("2006-01-02"))
	if touch {
		fmt.Printf("  Touch:    required for every signing operation\n")
	} else {
		fmt.Printf("  Touch:    disabled\n")
	}
	fmt.Printf("  CA cert:  %s\n", rootCAPath())
	if *out != "" {
		fmt.Printf("            %s\n", *out)
	}
	fmt.Println("\nNext: run \"yubica install\" to trust it, then \"yubica csr\" and \"yubica sign\".")
	return nil
}
