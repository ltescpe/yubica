package trust

import "testing"

func TestSlugFilename(t *testing.T) {
	cases := map[string]string{
		"Local Dev CA":                    "Local-Dev-CA",
		"idm.dev.test":                    "idm.dev.test",
		"Local dev Yubikey1/82 tibjoz CA": "Local-dev-Yubikey1-82-tibjoz-CA",
		"*.dev.test":                      "dev.test",
		"  weird**name  ":                "weird-name",
		"":                               "rootCA",
		"...":                            "rootCA",
	}
	for cn, want := range cases {
		if got := slugFilename(cn); got != want {
			t.Errorf("slugFilename(%q) = %q, want %q", cn, got, want)
		}
	}
}
