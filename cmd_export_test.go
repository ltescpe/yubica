package main

import "testing"

func TestCertFilename(t *testing.T) {
	cases := map[string]string{
		"idm.dev.test":                   "idm.dev.test.crt",
		"Local dev Yubikey1/82 tibjoz CA": "Local-dev-Yubikey1-82-tibjoz-CA.crt",
		"*.dev.test":                     "dev.test.crt",
		"  weird**name  ":               "weird-name.crt",
		"":                              "rootCA.crt",
		"...":                           "rootCA.crt",
	}
	for cn, want := range cases {
		if got := certFilename(cn); got != want {
			t.Errorf("certFilename(%q) = %q, want %q", cn, got, want)
		}
	}
}
