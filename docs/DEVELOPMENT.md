# aSSH: building and testing

Building from source and running the tests. Back to the [README](../README.md).

## Building and testing

```bash
git clone --recurse-submodules https://github.com/tpm2-trust/assh.git   # go-uefi-slim/ and go-tui-slim/ are submodules
go build ./cmd/assh
go test -count=1 ./...
```

The TPM tests need `swtpm` (they are skipped without it); the command's
tests need OpenSSH's `ssh` and `ssh-keygen`, and `openssl`. They log in
with OpenSSH's client through a `@cert-authority` line, check that it
refuses a temporary key until the key is in `known_hosts`, approve a
recorded state with a signature openssl made, move a CA with a PIN to
another state, certify through a broader slot after the OS changed, and
run the agent across reboots of the software TPM. A CA in an EFI variable
is tested against a directory in place of efivarfs; on a machine efivarfs
itself is used (kira's and safearch's VM runs).
