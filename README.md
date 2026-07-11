# yubica — a YubiKey-backed development CA

[![CI](https://github.com/ltescpe/yubica/actions/workflows/pipeline.yml/badge.svg?branch=main)](https://github.com/ltescpe/yubica/actions/workflows/pipeline.yml)
[![codecov](https://codecov.io/gh/ltescpe/yubica/branch/main/graph/badge.svg)](https://codecov.io/gh/ltescpe/yubica)
[![Release](https://img.shields.io/github/v/release/ltescpe/yubica)](https://github.com/ltescpe/yubica/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/ltescpe/yubica)](go.mod)
[![License: MIT](https://img.shields.io/github/license/ltescpe/yubica)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)](#requirements)

Like [mkcert](https://github.com/FiloSottile/mkcert), but the **root CA private key
is generated on and never leaves a YubiKey** (PIV applet). The key material is
non-exportable hardware — all CA signing happens on-card, guarded by your PIV PIN
(and optionally a physical touch).

## What it does

| Command | Purpose |
| --- | --- |
| `yubica init`    | Generate the RSA-2048 CA key **on the YubiKey**, self-sign a root cert, store it on-card, and export the public cert. |
| `yubica csr`     | Generate a fresh software leaf key **and** a CSR for given domains/IPs (no YubiKey needed). |
| `yubica sign`    | Sign a CSR with the on-card CA key, producing a leaf certificate. |
| `yubica info`    | Show the key configuration (algorithm, PIN/touch policy, origin) and stored certificate of a slot. Read-only, no PIN needed. |
| `yubica export`  | Print the root CA certificate (PEM) to stdout, or `--out <file>`. Passing a directory (e.g. `--out .`) saves it as `<CN>.crt`. Reads the cached `rootCA.pem`, or `--from-card` to read it off the YubiKey. |
| `yubica install` | Trust the root CA in the system store — macOS System keychain, or Linux `ca-certificates`/`update-ca-trust` — plus Firefox/Chrome NSS if `certutil` is present. `--uninstall` to remove. |
| `yubica version` | Print the build version. |

The CA key lives in PIV **slot `82`** (RETIRED1) by default — configurable with
`--slot` (accepts `82`–`95` and `9a`/`9c`/`9d`/`9e`, in hex, as `ykman` prints them).
The exported root certificate is cached at `~/.yubica/rootCA.pem` so `sign` and
`install` can find it automatically.

## Requirements

- **macOS or Linux** with a YubiKey 5 (PIV) already configured (PIN/PUK/management key
  set — use `ykman piv` for that; yubica assumes the card is provisioned).
- Go 1.22+. **`CGO_ENABLED=1` is mandatory** — `piv-go` links the native PC/SC
  stack; a pure-Go build will not link.
- On **Linux**, install the PC/SC headers to build (`libpcsclite-dev` on Debian/Ubuntu,
  `pcsc-lite-devel` on Fedora/RHEL) and have `pcscd` running to talk to the card. The
  released Linux binary is dynamically linked against `libpcsclite`, so `pcsc-lite` must
  be installed at runtime too. On macOS the PC/SC framework is built in.
- `yubica install`'s automatic system-trust works on both platforms; browser (NSS) trust
  additionally needs `certutil` (`nss` / `libnss3-tools`).

## Build

```sh
make build      # CGO_ENABLED=1 go build + ad-hoc codesign
make test       # unit tests (uses external linkmode; see note below)
make vet
```

> On Apple Silicon / recent macOS, Go's linker signature can be rejected with
> `zsh: killed  ./yubica`. `make build` re-signs ad-hoc (`codesign -s - yubica`) to avoid
> this. The unit tests build a pure-Go test binary, so `make test` forces
> `-linkmode=external` for the same reason.

## Usage

```sh
# 1. Create the root CA on the YubiKey (prompts for the PIV PIN)
./yubica init --cn "Local Dev CA" --years 10

# 2. Trust it (sudo prompts for your macOS password)
./yubica install

# 3. Make a leaf key + CSR for a service (shorthand: idm.dev.test)
./yubica csr --service idm            # writes idm.key.pem + idm.csr.pem

# 4. Sign the CSR with the on-card CA key (PIN, and touch if enabled)
./yubica sign --csr idm.csr.pem            # writes idm.crt (name derived from the CSR)

# Verify the chain
openssl verify -CAfile ~/.yubica/rootCA.pem idm.crt
```

## Naming convention

Local services are named `<service>.dev.test` (e.g. `idm.dev.test`). This uses the
**`.test`** TLD, which RFC 6761 reserves for testing — it is never delegated
publicly, and unlike `.local` (mDNS) or the real `.dev`/`.app` gTLDs (HSTS-preloaded,
force HTTPS) it has no special resolver behavior to fight. `dev` here is just a
subdomain of `.test`, **not** the public `.dev` gTLD.

`yubica csr --service idm` is shorthand for the `idm.dev.test` name; override the
base with `--domain` (e.g. `--service idm --domain lab.test` → `idm.lab.test`), and
add extra names/IPs with `--san`. The long form (`--san` only) still works.

Serve `leaf.crt` + `leaf.key.pem` from any TLS server and browsers will trust it
once `yubica install` has run.

### Notable flags

- `yubica init` — the CA key requires a physical YubiKey touch for **every** signing op by default. Pass `yubica init --no-touch` to disable.
- `yubica init --slot 9c` — use a different PIV slot.
- `yubica csr --service idm` — shorthand for the `idm.dev.test` name (`--domain` to change the base).
- `yubica csr --algo rsa` — RSA-2048 leaf key instead of the default ECDSA P-256.
- `yubica sign --days 398` — leaf lifetime. 398 is the default because Safari/Chrome
  reject locally-trusted server certs valid longer.
- `yubica export --from-card` — read the CA cert off the YubiKey instead of the cached copy.

## Security notes

- The **only** private key written to disk is the *leaf* key from `yubica csr`
  (mode `0600`). The CA private key never exists off the YubiKey.
- Signing requires the PIV PIN each session (PIN policy: once). By default the CA
  key is also touch-protected (touch policy: always), so every signature — including
  the self-sign during `init` — needs a physical tap. Disable with `init --no-touch`.
- This is a **development** CA. Don't install it on machines you don't control, and
  don't use it for anything public-facing.

## Layout

```
main.go            subcommand dispatch
config.go          config dir + slot parsing helpers
cmd_init.go        yubica init
cmd_csr.go         yubica csr
cmd_sign.go        yubica sign
cmd_info.go        yubica info
cmd_export.go      yubica export
cmd_install.go     yubica install
internal/yk        YubiKey PIV wrapper (open, PIN, mgmt key, on-card signer)
internal/ca        x509 templates, CSR creation, PEM I/O
internal/trust     macOS keychain / Linux ca-certificates + NSS trust installation
```

## Releases & supply chain

Tagging `v*` runs the `release` workflow (test → build → publish). Every release binary
(`yubica-linux-amd64`, `yubica-darwin-arm64`) is built once in CI and carries **signed SLSA
build provenance** via [GitHub artifact attestation](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds).
The provenance is signed through the Sigstore public-good instance, bound to this
repository's workflow identity (OIDC — no keys or secrets), and recorded in the public
transparency log; you can browse it under the repo's **Attestations** tab. Each release
attaches the binaries and a `SHA256SUMS` file.

Verify a downloaded binary against the repo's attestation:

```sh
gh attestation verify yubica-linux-amd64 --repo ltescpe/yubica
```

This checks that the binary was built by this repo's workflow. `gh attestation verify` can
also run fully offline with a downloaded `--bundle`.

### Installing a release binary

Download the binary for your platform (and `SHA256SUMS`) from the
[releases page](https://github.com/ltescpe/yubica/releases), then verify its provenance:

```sh
gh attestation verify yubica-darwin-arm64 --repo ltescpe/yubica
```

**macOS** — the binaries are ad-hoc signed but **not Apple-notarized** (no paid Developer
ID), so Gatekeeper quarantines internet downloads and refuses to run them with *"Apple could
not verify … is free of malware"*. Clear the quarantine attribute, then run:

```sh
xattr -d com.apple.quarantine yubica-darwin-arm64   # or: xattr -c yubica-darwin-arm64
chmod +x yubica-darwin-arm64
./yubica-darwin-arm64 version
```

Alternatively, right-click the binary in Finder → **Open**, or approve it under System
Settings → Privacy & Security → **Allow Anyway**. The signed attestation verified above —
not Apple's notarization — is the integrity guarantee here.

**Linux**:

```sh
chmod +x yubica-linux-amd64
./yubica-linux-amd64 version   # needs pcsc-lite at runtime (see Requirements)
```

## License

Released under the [MIT License](LICENSE).
