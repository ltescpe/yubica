# yubica — build requires CGO (piv-go links the system PC/SC stack).
# On Apple Silicon the freshly linked binary is re-signed ad-hoc, otherwise
# newer macOS may reject Go's linker signature with "killed: 9".
# On Linux, install the PC/SC headers first: apt-get install libpcsclite-dev
# (or pcsc-lite-devel), and pcscd must be running to talk to the YubiKey.

BINARY := yubica

.PHONY: build test vet clean

build:
	CGO_ENABLED=1 go build -o $(BINARY) .
	@if [ "$$(uname)" = "Darwin" ]; then codesign -s - -f $(BINARY) >/dev/null 2>&1 || true; fi

test:
	CGO_ENABLED=1 go test -ldflags="-linkmode=external" ./...

vet:
	CGO_ENABLED=1 go vet ./...

clean:
	rm -f $(BINARY)
