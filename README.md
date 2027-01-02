# aSSH: an SSH host key that never leaves the TPM

aSSH gives an SSH server a host key that is made inside the TPM, one per
boot, and certified by a certificate authority (CA) that is inside the TPM
too. The CA signs only while the machine is in a boot state its authority
approved. No host key and no secret of one is ever stored - not on the
disk, not in a boot image. Clients trust the CA with one `known_hosts`
line, which stays the same through reboots, updates and new PCR states.

It is a Go library and a command, `assh`. Who uses it:

- [kira](https://github.com/tpm2-trust/kira), as a library (a git
  submodule): the SSH server of its boot image, the CA approved by its
  signing key, kept outside the disk with `persist`.
- [safearch](https://github.com/tpm2-trust/safearch), as the command in
  its image and initrd: `assh agent` for sshd, `ca` with the PIN, `tpm
  sha1`, `efivar` for its own variables.
In plain words: an SSH server proves who it is with its *host key*. If
that key sits in a file, anyone who copies the disk can impersonate the
machine. aSSH keeps the key inside the machine's **TPM** (Trusted Platform
Module, the security chip on the mainboard) and lets the TPM sign a host
certificate only when the machine booted the software you approved. The
boot is measured into the TPM's **PCRs** (Platform Configuration
Registers: hashes of the firmware, boot loader, kernel and Secure Boot
state). It is for administrators of machines reached over SSH - servers,
appliances, boot images that unlock a disk remotely - who want clients to
detect a copied or tampered machine without re-keying on every update.

## How it fits

aSSH is the shared bottom of [tpm2-trust](https://github.com/tpm2-trust):
it knows nothing of its users. It uses
[go-uefi-slim](https://github.com/tpm2-trust/go-uefi-slim) for EFI
variables and [go-tui-slim](https://github.com/tpm2-trust/go-tui-slim) to
keep a PIN out of swap (both git submodules).

```mermaid
flowchart LR
  AUTH["authority<br/>a key elsewhere, or a PIN in the TPM"] -->|"approves a boot state"| CA["CA in the TPM"]
  CA -->|"certifies, in an approved state"| HK["host key of this boot<br/>in the TPM"]
  HK -->|"signs for sshd or assh serve"| CL["SSH client<br/>one @cert-authority line"]
```

## Status

In development, used by kira and safearch. No backwards compatibility: a
CA file of another format version is refused, and the CA is created again
(no migrations). go-tpm is pinned to an unreleased upstream commit
([Known limits](docs/SECURITY.md#known-limits)).

## Requirements

- Linux with a TPM 2.0 (`/dev/tpmrm0`), run as root for the TPM and the
  server.
- Go 1.26 or later, to build; OpenSSH's sshd when serving through `assh agent`.
- Optional: UEFI with efivarfs, to keep the CA in an EFI variable.
- Tested with OpenSSH 10.6.

## Install

aSSH has no package of its own (safearch builds the command into its
image). From source, with its submodules:

```bash
git clone --recurse-submodules https://github.com/tpm2-trust/assh.git
cd assh
go build -o /usr/bin/assh ./cmd/assh
install -m 644 systemd/assh-agent.service /etc/systemd/system/
```

## Quick start: sshd with a host key in the TPM

The authority in the TPM, opened by a PIN: no key to keep anywhere else.
On the machine, as root:

```bash
go build -o /usr/bin/assh ./cmd/assh
install -m 644 systemd/assh-agent.service /etc/systemd/system/

# 1. The TPM's dictionary attack protection, and a lockout authorization (asked twice; keep it off the machine)
assh tpm da --new-lockout-auth --max-tries 3 --recovery 1800 --lockout-recovery 1800

# 2. The CA's settings: two slots, the CA in an EFI variable
mkdir -p /etc/assh
cat >/etc/assh/assh.conf <<'EOF'
ASSH_CA=efi:AsshCA
ASSH_AUTHORITY_TPM=yes
ASSH_CA_SLOT_0=0,2,4,7
ASSH_CA_SLOT_0_SIGNED=11
ASSH_CA_SLOT_1=7
ASSH_CA_SLOT_1_SIGNED=11
ASSH_PCR_KEY=/etc/assh/pcr.pem
ASSH_PCR_SIGNATURE=/run/systemd/tpm2-pcr-signature.json
EOF

# 3. sshd takes its host key from the agent
echo 'Include /run/assh/sshd.conf' >/etc/ssh/sshd_config.d/assh.conf
systemctl enable assh-agent.service
reboot
```

After that boot the agent serves a temporary key (there is no CA yet),
has recorded the PCRs of both slots and closed the CA (PCR 15). Create the CA
and approve the recorded state:

```bash
assh ca create                                   # asks for the new PIN twice; prints the known_hosts line
assh ca approve --values /run/assh/agent.pcrs.json   # every slot: shows what it approves, asks, then the PIN
reboot
```

A CA signs from the boot after its creation; from then on the host key
is certified. On every client:

```
@cert-authority host.example,192.0.2.10 ecdsa-sha2-nistp256 AAAA...   # the line ca create printed
```

`assh ca show` prints that line again, the slots, the approvals, and
whether the CA signs in the state the PCRs hold now. A firmware or kernel
update: [Over the machine's life](docs/OPERATIONS.md#over-the-machines-life).

More: [every command](docs/COMMANDS.md), [every setting](docs/CONFIGURATION.md),
[a key elsewhere instead of a PIN](docs/AUTHORITY.md#a-key-elsewhere),
[`assh serve`, a server of its own](docs/SERVING.md#a-server-of-its-own-assh-serve).

## Security in short

- No host key, and no secret of one, is ever stored; a cleared TPM or
  wiped EFI variables lose the CA for good (no backup, by design).
- **Root while the server runs** can have the TPM sign with this boot's
  host key, until the next reboot. **Whoever holds the authority** can
  approve another state: keep it off the machine, or use the PIN.
- With the PIN in the TPM, set a lockout authorization and keep it off
  the machine (`assh tpm da --new-lockout-auth`).
- **Never use `StrictHostKeyChecking=accept-new`** for such a host: it
  takes a temporary key without asking
  ([The temporary key](docs/ARCHITECTURE.md#the-temporary-key)).

Detail: [docs/SECURITY.md](docs/SECURITY.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - the keys, slots and approvals, the close (PCR 15), the temporary key
- [docs/AUTHORITY.md](docs/AUTHORITY.md) - who approves: a key elsewhere, a PIN in the TPM, once; PCRs a build signs
- [docs/OPERATIONS.md](docs/OPERATIONS.md) - updates, a cleared TPM, removing a CA, the CA in an EFI variable, the SHA-1 bank
- [docs/SERVING.md](docs/SERVING.md) - `assh agent` for sshd, `assh serve` and its privilege separation
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) - assh.conf: every key, its flag and default
- [docs/COMMANDS.md](docs/COMMANDS.md) - every `assh` subcommand
- [docs/LIBRARY.md](docs/LIBRARY.md) - the Go packages: `hostkey`, `server`, `agent`, `persist`, `sandbox`
- [docs/SECURITY.md](docs/SECURITY.md) - what it protects against, what not, known limits
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) - building and testing (swtpm, OpenSSH)
- [HISTORY.md](HISTORY.md) - why the design is as it is

## Contributing and testing

`go test -count=1 ./...` with `swtpm` installed; see
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and [AGENTS.md](AGENTS.md) for
the rules the code keeps.

## License

BSD 3-Clause, see [LICENSE](LICENSE).
