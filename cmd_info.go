package main

import (
	"flag"
	"fmt"

	"yubica/internal/ca"
	"yubica/internal/yk"
)

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	slotStr := fs.String("slot", "82", "PIV slot to inspect, in hex (82-95, or 9a/9c/9d/9e)")
	if err := fs.Parse(args); err != nil {
		return err
	}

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

	fmt.Printf("YubiKey firmware: %s\n", card.Version())
	if serial, err := card.Serial(); err == nil {
		fmt.Printf("Serial:           %d\n", serial)
	}
	fmt.Printf("\nSlot %s (%s)\n", slot.String(), yk.SlotName(slotN))

	ki, present := card.KeyInfo(slot)
	if !present {
		fmt.Println("  Private key:   <empty>")
	} else {
		fmt.Printf("  Private key:   %s\n", yk.AlgorithmString(ki.Algorithm))
		fmt.Printf("  Origin:        %s\n", yk.OriginString(ki.Origin))
		fmt.Printf("  PIN policy:    %s\n", yk.PINPolicyString(ki.PINPolicy))
		fmt.Printf("  Touch policy:  %s\n", yk.TouchPolicyString(ki.TouchPolicy))
		if ki.PublicKey != nil {
			fmt.Printf("  Public key:    %s\n", ca.PublicKeyString(ki.PublicKey))
		}
	}

	cert, err := card.Certificate(slot)
	if err != nil {
		fmt.Println("  Certificate:   <none>")
		return nil
	}
	fmt.Println("  Certificate:")
	fmt.Printf("    Subject:     %s\n", cert.Subject)
	fmt.Printf("    Issuer:      %s\n", cert.Issuer)
	fmt.Printf("    Serial:      %x\n", cert.SerialNumber)
	fmt.Printf("    Public key:  %s\n", ca.PublicKeyString(cert.PublicKey))
	fmt.Printf("    Is CA:       %t\n", cert.IsCA)
	fmt.Printf("    Not before:  %s\n", cert.NotBefore.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("    Not after:   %s\n", cert.NotAfter.Format("2006-01-02 15:04:05 MST"))
	return nil
}
