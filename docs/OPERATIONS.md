# aSSH: over the machine's life

Updates that change the PCRs, assh.conf's slots, a cleared TPM, removing a CA, where the CA is kept, and the SHA-1 bank. Back to the [README](../README.md).

## Over the machine's life

### When the PCRs change

A firmware update, a new Secure Boot key or another boot path changes the
PCRs. A broader slot may still certify; when none does, the server serves
a temporary key until the authority approves the new state. The CA and
the clients' trust in it stay as they are.

1. **Boot the new state.** `agent` and `serve` record the values of every
   PCR a slot reads before they close the CA, also when the CA does
   not sign (`--state`; `/run/assh/agent.pcrs.json`,
   `/run/assh/serve.pcrs.json`). The file holds the boot's first start: a
   restart keeps it (it would find the CA closed).
2. **The authority approves that file** for the slots that should hold it
   (`ca approve --values FILE --slot N`).
3. **Reboot.** The CA was closed at this boot; the approval takes
   effect at the next.

The values may come from elsewhere: a program that knows the next boot's
PCRs - kira replays the firmware's event log and predicts PCR 11 -
approves them with the library (`CA.Approve`, `CA.AddApproval`) before the
reboot. `ca approve --events PCR:EVENT` calculates a PCR from zero with
the events given (a move ahead: a PCR as another combination's boot
leaves it). Approve only a state you trust: in it, the CA signs.

### The slots follow assh.conf

`ca create` makes every slot the file names; after an edit every command
takes the file's slots as they are - `agent` and `serve` at their next
start, nothing to run. A slot added signs nothing until approved; one
taken away, or whose PCRs changed, loses its approvals. The CA file keeps
what it has until a command saves the CA (`ca approve`), so an edit undone
brings the approvals back. The key type, the bank, the ref and the open
value of PCR 15 are the CA's for good: a file that differs in them is not applied (the
CA's own slots, and a warning).

### When the TPM is cleared, the CA is lost

TPM2_Clear (`tpm2_clear`, "Clear TPM" in the firmware's setup, a firmware
update that resets a firmware TPM) gives the owner hierarchy a new storage
seed, and another TPM (a new mainboard) has one of its own. The wrapped
copies of the CA and of A then load nowhere, and P and G are gone
with the clear. Nothing brings the CA back, by design: a CA that could be
restored would be a secret kept outside the TPM.

What remains is what a new machine needs: `ca create`, an approval, and
the new `known_hosts` line on every client. Until then the temporary key
lets you log in - after checking its fingerprint - to do it.

### Removing a CA

`ca remove --ca FILE` removes the CA file and, for the authority in the
TPM, its PIN index and counter. An index goes only where
the TPM holds one defined exactly as aSSH defines it at that handle -
attributes, size, policy; the counter's policy names the PIN index the TPM
holds and its value, read there. What the file says is no proof: a file
edited to name another program's index leaves that index. With no file,
the handles of assh.conf or the flags are taken by the same rule. No PIN:
the owner authorization is enough. Clients then need a new line for the
next CA.

A CA in a variable of aSSH's vendor GUID that does not parse (another version
of the format, damaged) is removed too, with the indices at the handles of
assh.conf or the flags, by the same rule. A plain file or another GUID's
variable that does not parse stays, and the error says so: `--ca` may not name
a CA at all.

What is left is named, and `--force` removes it - for what a previous
installation left at aSSH's handles (an index of another format, a CA file
lost): every index at the handles of assh.conf or the flags, never one a
CA file names, each shown (handle, size, attributes, Name) and removed
after a confirmation (`--yes` for scripts).

## Where the CA is kept: a file or an EFI variable

Wherever a CA file goes (`--ca`, `--out`, `ASSH_CA`, `hostkey.LoadCA`,
`CA.Save`), `efi:NAME` names an EFI variable instead: efivarfs's
`/sys/firmware/efi/efivars/NAME-24415b90-39be-45c0-a9a3-d547ebe28ea0`,
non-volatile, boot service and runtime access, written in one piece
(compact JSON, about 1.2 KB with two slots and an approval in each). `ca
create --out efi:NAME` writes no `.pub`: the known_hosts line it prints is
the public key.

It is for a machine with no other place that survives a reboot (a
read-only image), and for an approval of a slot that measures the boot
image: inside that image it would change the measurement it approves.
Nothing in the variable is secret, so it is a plain variable, no
authenticated write. Whoever can write it (root, the firmware) can delete
the CA, never make it sign: a forged or edited approval is refused, a copy
loads in no other TPM. An older approval written back works only if the
machine boots that older state, and a counter revokes it.

The variable is the CA's only copy: firmware that wipes its variables
(some firmware updates, a reset of the NVRAM) loses the CA as a cleared
TPM does.

## The SHA-1 bank

A CA reads one PCR bank: `sha256`, `sha1`, or `auto` (`--bank`,
`ASSH_CA_BANK`). `auto` takes SHA-256 where the TPM has that bank active,
and SHA-1 only on a TPM whose firmware activates nothing else (an old
ThinkPad's) and only while the TPM allows it:

```bash
assh tpm sha1            # the active banks, whether sha1 is allowed, what auto is
assh tpm sha1 --allow    # NV index 0x01802914, defined by the owner
assh tpm sha1 --forbid
```

With `auto` on such a TPM, without the index, `agent` and `serve` serve a
temporary key and record nothing, `ca create` refuses, and a CA that reads
SHA-1 certifies nothing after `--forbid`. The index holds nothing and is
not signed: where SHA-256 is active it changes nothing, and which banks
are active only the firmware decides (TPM2_PCR_Allocate needs the platform
hierarchy). SHA-1 is the weaker hash: a collision helps an attacker who
chose both inputs, and the values a slot reads come from firmware, signed
images and Secure Boot variables, not from them.
