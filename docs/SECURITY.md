# aSSH: security

What aSSH protects against, what it does not, and its known limits. Back to the [README](../README.md).

## Security

What it protects against, with any authority: a copy of the disk or the
boot image (no key in it), another machine (the CA loads in this TPM
alone), another PCR state (the CA does not sign), a process after the
close - or in the boot that created the CA, or after the agent failed -
(no certificate: the TPM enforces PCR 15 in the CA's own policy, not an
approval), a
CA file or assh.conf edited by root (the TPM checks the CA; the owner reads
what is approved; `ca remove` removes nothing that is not aSSH's), a
compromise of the SSH code (no key in that process; no namespace it could
make, no process of its uid that could attach to it).

What it does not:

- **Root while the server runs** can read the host key's authorization
  value from its memory and have the TPM sign with it - until the next
  reboot, and on this machine only.
- **Whoever holds the authority** can approve another state: keep a key
  elsewhere on a token, or off the machine.

The authority in the TPM, against root on the device with the owner
authorization empty, as on most machines:

| Attack | Result |
|---|---|
| guessing the PIN, through A or G | the TPM's lockout, which root cannot reset without the lockout authorization |
| an approval of an older generation, in the file or put back into it | refused by PolicyNV in the TPM |
| undefining P and defining it again alike, with a PIN of one's own | the clone has P's Name but never its value k: the TPM sets a counter's first value above any value a counter of that Name had (TPM 2.0 Part 1, 37.2.6.3). It opens neither A nor G |
| undefining G and defining it again alike | until it is incremented its Name differs and the CA signs nothing; it cannot be incremented without the PIN; the owner's next `--next-generation` lands above every old value |
| replacing G with another index | the CA signs nothing; `ca approve --redefine-counter`, with the PIN, puts G back |
| copying the CA file to another TPM | neither the CA nor A loads there |
| setting PCR 15 back after the close | no command does but a reset of the TPM: a reboot, which runs the boot's code before anything of root's |

Not protected against:

- **Deleting** G stops the CA until `--redefine-counter`; **deleting P**
  ends approvals for good (no P can hold k again: the rule that stops the
  clone). `Issue` keeps working with the current approval; after the next
  change of the bound PCRs the CA must be created again, with a new
  known_hosts line. Both need only the owner authorization: a denial of
  service, never a way in.
- **Root that watches the PIN being typed** - reading the terminal or
  assh's memory - has it. Type it only in a system you trust.
- The key that salts the PIN's sessions is read from the TPM over the same
  bus; an active interposer on the bus could substitute it. It is not
  checked against the TPM's endorsement key.

## Known limits

- **go-tpm is pinned to an unreleased commit**
  (`v0.9.9-0.20261030171821-c395998989d7`): v0.9.8 fails to sign with a
  host key whose random authorization value has a zero byte inside
  (google/go-tpm#446), and has no TPM2_NV_ChangeAuth (google/go-tpm#452,
  for `tpmadmin`). Move to the first release with both.
- **RSA-2048 host keys** sign rsa-sha2-256 in `serve` (many TPMs lack
  SHA-512); the agent's `sshd.conf` offers rsa-sha2-512 only where the TPM
  has it.
- **A cleared TPM, or wiped EFI variables, lose the CA**: there is no
  backup of it.
