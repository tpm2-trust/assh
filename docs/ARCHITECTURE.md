# aSSH: how it works

The keys, the slots and approvals the CA signs under, the close (PCR 15) and the temporary key. Back to the [README](../README.md).

## How it works

### The keys

| Key | What it is | Where it is | Does it leave the TPM? | What lets it sign |
|---|---|---|---|---|
| **CA** | the machine's identity to SSH clients: ECDSA P-256 or RSA-2048 | made in the TPM; the CA file holds the TPM's wrapped copy | never: `fixedTPM` and `fixedParent`, the wrapped copy loads in this TPM alone | a PCR state the authority approved in one of its slots; no password |
| **authority** | the key whose signatures approve PCR states | elsewhere (a file, a YubiKey, an HSM), or in the TPM (the key A, its wrapped copy in the CA file) | elsewhere: only its public key comes to the TPM. In the TPM: made there, never leaves | elsewhere: whatever guards that key. In the TPM: the PIN |
| **host key** | the key of one boot: certified by the CA, or temporary | made in the TPM under the NULL hierarchy; stored nowhere | never; it loads nowhere after the next reboot | an authorization value in the server process's memory alone |

```mermaid
flowchart TD
  AUTH["authority<br/>a key elsewhere, or in the TPM with a PIN"]
  CA["CA, in the TPM<br/>policy: PolicyAuthorize(authority)"]
  HK["host key of this boot<br/>in the TPM, NULL hierarchy"]
  CL["SSH client<br/>@cert-authority line"]
  AUTH -->|"approval: signs a PCR state of a slot"| CA
  CA -->|"certifies, while the PCRs hold an approved state"| HK
  HK -->|"signs every key exchange of this boot"| CL
  CL -.->|"trusts"| CA
```

A new host key at every boot asks the clients nothing. The certificate's
principal is `*` by default (any name; the pattern in `known_hosts`
chooses the hosts) - OpenSSH refuses a host certificate without a
principal. Tested with OpenSSH 10.6.

Nothing in the CA file is a secret: the wrapped copies load in this TPM
alone, the rest are public keys and signatures. The CA, the authority in
the TPM and the host keys are noDA: a dictionary attack lockout never
stops them.

### Slots and approvals

The CA's policy is fixed when it is made (`ca create`), and names no PCR:

```
CA policy = PolicyAuthorize(Name of the authority, policyRef)
```

The Name is a hash of the authority's public key as the TPM loads it. The
policyRef binds the approvals to this one CA: it is `SHA-256` over the CA's
use (`--ref`, `assh` by default, at most 64 bytes) and a nonce of 32 random
bytes drawn at its creation, both in the CA file. An authority with several
CAs - on one machine or on many - signs approvals that do not cross over,
whatever use and PCRs the CAs share; the statement an approval is signed
from shows the use and the nonce, and its digest follows from them. Within
one CA, slots with the same PCRs share an approval. Since no PCR is in the
policy, the CA and the clients' line stay the same through every change of
the PCRs.

**Slots.** A CA has up to 16 slots, 0 to 15, each a PCR selection
(`ASSH_CA_SLOT_<N>`; `ca create --pcrs` is slot 0). A slot needs no key to
be added: it lets the CA sign nothing until the authority approves a state
in it. Which PCRs a slot reads is yours to choose - PCR 11 (a unified
kernel image) or 14 (what an OS measures) to bind the OS, or only the
firmware and the Secure Boot state. Put the narrow selections first:

```
slot 0   PCR 0,2,4,7+11  the firmware, option ROMs, the loaded images, Secure Boot,
                         a unified kernel image signed for PCR 11             -> certified
slot 1   PCR 7+11        Secure Boot and that image; firmware may have changed -> certified
none                                                                          -> temporary key
```

(`+11`: PCR 11 signed; `ASSH_CA_SLOT_<N>_SIGNED`.) Every slot reads PCR 7 and
the image. Where nothing signs the image and Secure Boot does not check the
command line and the initrd (GRUB) that is `0,2,4,7,8,9` and `7,8,9`, approved
after every rebuild.

An OS that went wrong still gets a certificate through slot 1, and from
that session its new state is approved for slot 0.

**An approval** (`ca approve --slot N`) is the authority's signature over
one PCR state of one slot:

```
approved       = PolicyPCR(the slot's PCRs, H(their values))  [; PolicyNV(G == n)   with a counter]
ApprovalDigest = SHA-256(approved ‖ policyRef)
```

The approval - the slot, the PCR values, the generation n, the signature -
goes into the CA file. It is a public statement ("the CA may sign while
the PCRs hold these values"), not a secret. The digest is computed
without the TPM, so a key elsewhere can sign it on another machine.

**Issue.** When a server starts it takes the slots from 0 up, and the
first with an approval for the PCRs as they are now:

```mermaid
sequenceDiagram
  participant S as assh agent / serve
  participant T as TPM
  S->>T: load the CA and the authority (owner hierarchy)
  S->>T: VerifySignature(authority, ApprovalDigest, signature)
  T-->>S: ticket, only if the authority signed it
  S->>T: policy session: PolicyPCR(the slot's PCRs as they are now)
  S->>T: with a counter: PolicyNV(G == n as it is now)
  S->>T: PolicyAuthorize(approved, policyRef, ticket)
  S->>T: PolicyCommandCode(Sign) ; PolicyPCR(15 == open value): not closed
  Note over T: the session's digest is the CA's policy<br/>only if the state is the approved one<br/>and PCR 15 was not extended
  S->>T: make the host key (NULL hierarchy)
  S->>T: Sign the host certificate with the CA, in that session
  S->>T: PCR_Event(15, "assh-close"): the CA signs nothing more this boot
```

An approval edited in the file fails the signature check; one for
another state fails PolicyPCR; one of an older generation fails PolicyNV.
Both keys are loaded in the owner hierarchy: PolicyAuthorize refuses the
ticket of a NULL-hierarchy key. When no slot holds, the host key is
temporary.

The CA's whole policy, fixed at creation:

```
CA policy = PolicyAuthorize(authority, ref) ; PolicyCommandCode(Sign) ; PolicyPCR(15 == open value)
```

The part after PolicyAuthorize is the CA's own: no approval can leave it
out. In an approved state the CA signs and does nothing else (no Certify,
no Quote), and only while PCR 15 holds its open value. Its ADMIN role goes through
the policy too (`adminWithPolicy`), so no empty password reaches it.

### The close: PCR 15

PCR 15 is part of the CA's own policy: `PolicyPCR(15 == open value)`,
after PolicyAuthorize, fixed when the key is made. The open value is zero -
PCR 15 as every boot starts it. Closing the CA is an extend of PCR 15,
`TPM2_PCR_Event(15, "assh-close")` (in every bank; the same digest as
`systemd-pcrextend --pcr=15 assh-close`): from then on the CA signs
nothing in any slot, whatever an approval says - also an approval of a
slot that reads PCR 15 as it is after the close - until
`TPM2_Startup(CLEAR)`: the next boot. A resume from suspend (S3) keeps
the PCR; a resume from hibernation is a boot, which starts it at zero
again - whoever resumes must close first.

- `agent` and `serve` close it right after the host key is certified - and
  on every other way out, a failure at any step included, and a signal
  (SIGTERM, SIGINT, SIGHUP) from before the TPM is opened on
  (`hostkey.CloseOnSignal`: a signal's default action would end the
  process without its defers). The unit runs
  `assh close` after the agent too (`ExecStopPost=`), which also closes it
  when the agent could not start, or assh.conf does not parse. `close`
  needs no CA file.
- The close is a ladder (`hostkey.Close`; `assh close` says which way it went):
  1. PCR 15 extended, tried once more, read back in every bank: a register that
     holds what it held is a failure.
  2. Not moved and the TPM answers: the kill switch. `shEnable` cleared with the
     owner's empty authorization (the platform's if that refuses), then `ehEnable`
     and, last, `phEnable` with the platform's, whose authorization goes random
     first: every `TPM2_Startup` sets `phEnable` again, also a resume from S3,
     which keeps the rest. A firmware that locked the platform refuses those, which
     is said and is no failure. With `shEnable` clear no key and no owner NV index
     answers; keys under the NULL hierarchy (the temporary host key) and extends
     still work. `TPM2_Startup(CLEAR)` sets them again: the next boot.
  3. Refused too: PCR 7 extended, read back. It closes a CA only through slots that
     read PCR 7.

  2 and 3 are a success that says so (`CloseResult.Degraded`): the caller's boot
  may go on, without a CA. All three failed is an error (`*CloseError`, which says
  whether the TPM still answers), never a success.

  **NOTE for owners with an owner password:** step 2 is not available unless the
  platform's authorization is empty, which firmware rarely leaves it; such a
  machine has step 3 alone, which covers slots that read PCR 7.
- Where systemd's `/run/log/systemd` is there, the close appends
  systemd-pcrextend's own record to `tpm2-measure.log` (one JSON text sequence
  record, every bank's digest), for whoever replays PCR 15; its trouble is said
  on stderr, and changes nothing of the close.
- **A CA is created closed**: `ca create` extends PCR 15, so the CA signs
  from the next boot on, never in a boot where PCR 15 has been zero to
  every process (a system that measures nothing into it). The one
  exception is a CA whose authority is made once ([Once](AUTHORITY.md#once)): `ca create
  --open-events EVENT,...` (`ASSH_CA_OPEN_EVENTS`) makes its open value
  what those events, measured from zero, make PCR 15 - what an initrd
  measures there before the agent (safearch's combination) - and leaves it
  open in the boot that makes it, until `agent` or `serve` closes it: for
  a creation where nothing untrusted runs before them. Any other CA
  refuses it: its approvals come later, in a running system, where an open
  CA signs for whoever comes first.
- Nothing is defined for it in the TPM, and nothing can reopen it: a PCR
  is never set back but by a reset of the TPM (a reboot). PCR 15 is not
  resettable from software on a PC Client TPM (only 16 and 23 are; 17-22
  by locality 4 alone). Extending it takes no authorization: any process
  with the TPM's device can close the CA early - a denial of service,
  never a way in.
- Everything else that measures into PCR 15 before the server closes the
  CA closes it too (systemd's machine-id, file systems and volume keys,
  which on systemd run after the initrd or after a volume is opened): a
  CA open at zero signs only where its server runs before them. An
  approval of a slot that reads PCR 15 is possible and adds nothing.

### The temporary key

When no slot certifies - none approved for the PCRs as they are, the
counter gone, a CA file the TPM cannot load (a cleared or another TPM), or
no CA yet - `serve` and `agent` serve a **temporary host key**: made in
the TPM under the NULL hierarchy like every host key, gone at the next
reboot, not certified. They log its fingerprint and, for each slot, what
differs:

```
assh: host key SHA256:… is TEMPORARY: slot 0: PCR 7 not as approved; slot 1: PCR 7 not as
      approved. ssh reports an unknown host key: compare its fingerprint with this one
```

A client that trusts only the CA refuses the key (`StrictHostKeyChecking
yes`: "Host key verification failed"; `ask`: it shows the fingerprint and
asks). Compare it with the one on the console or in the journal and take
it for this boot: `ssh -o StrictHostKeyChecking=ask`, or the key's line in
`known_hosts`. A certified key of a later boot is taken beside that line;
remove it once the state is approved.

- It is made in the TPM, not in software: root could copy a software key
  and use it after the reboot against a client that took it.
- **`StrictHostKeyChecking=accept-new` takes a temporary key without
  asking** - anyone's, on a network an attacker controls - and keeps it.
  Do not use it for such a host.
- A CA file that cannot be read, or a TPM that cannot be opened, is an
  error, not a temporary key.
- **Before the CA exists** - its file or EFI variable not there, and
  assh.conf naming the slots - the PCRs of those slots are recorded. The
  CA is then created and this boot's recorded state approved (the [quick
  start](../README.md#quick-start-sshd-with-a-host-key-in-the-tpm)); the next boot certifies. Not in the same boot: a new CA is
  closed, or any process could have it certify.
