package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"yubica/internal/ca"
)

// stringList is a repeatable flag (e.g. --san a --san b).
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func cmdCSR(args []string) error {
	fs := flag.NewFlagSet("csr", flag.ContinueOnError)
	service := fs.String("service", "", "service label; builds <service>.<domain> as the name")
	domain := fs.String("domain", "dev.test", "base domain appended to --service")
	cn := fs.String("cn", "", "leaf certificate Common Name (defaults to the first SAN)")
	var sans stringList
	fs.Var(&sans, "san", "subject alternative name; repeatable, or comma-separated (DNS or IP)")
	keyOut := fs.String("key", "leaf.key.pem", "path to write the generated private key")
	csrOut := fs.String("out", "leaf.csr.pem", "path to write the CSR")
	algo := fs.String("algo", "ecdsa", "leaf key algorithm: ecdsa (P-256) or rsa (2048)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	// --service idm --domain dev.test  =>  idm.dev.test as the primary name.
	if *service != "" {
		fqdn := *service + "." + *domain
		sans = append(stringList{fqdn}, sans...)
	}

	if len(sans) == 0 {
		return errors.New("provide --service (e.g. --service idm) or at least one --san")
	}

	// Name the output files after the service unless the user set them explicitly.
	if *service != "" {
		if !set["key"] {
			*keyOut = *service + ".key.pem"
		}
		if !set["out"] {
			*csrOut = *service + ".csr.pem"
		}
	}

	commonName := *cn
	if commonName == "" {
		commonName = sans[0]
	}

	key, err := ca.GenerateKey(*algo)
	if err != nil {
		return err
	}
	if err := ca.WriteKeyPEM(*keyOut, key); err != nil {
		return err
	}

	der, err := ca.CreateCSR(commonName, sans, key)
	if err != nil {
		return err
	}
	if err := ca.WriteCSRPEM(*csrOut, der); err != nil {
		return err
	}

	fmt.Printf("✓ Generated %s leaf key and CSR\n", *algo)
	fmt.Printf("  CN:   %s\n", commonName)
	fmt.Printf("  SANs: %s\n", strings.Join(sans, ", "))
	fmt.Printf("  Key:  %s\n", *keyOut)
	fmt.Printf("  CSR:  %s\n", *csrOut)
	fmt.Printf("\nNext: yubica sign --csr %s\n", *csrOut)
	return nil
}
