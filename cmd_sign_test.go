package main

import "testing"

func TestDeriveCertPath(t *testing.T) {
	cases := map[string]string{
		"idm.csr.pem":         "idm.crt",
		"leaf.csr.pem":        "leaf.crt",
		"idm.csr":             "idm.crt",
		"idm.req":             "idm.crt",
		"idm.pem":             "idm.crt",
		"path/to/idm.csr.pem": "path/to/idm.crt",
		"request":             "request.crt",
		"idm.foo":             "idm.crt",
	}
	for in, want := range cases {
		if got := deriveCertPath(in); got != want {
			t.Errorf("deriveCertPath(%q) = %q, want %q", in, got, want)
		}
	}
}
