# aSSH: the authority

Who may approve a boot state: a key elsewhere, a PIN in the TPM, or once at creation; and PCRs a build signs. Back to the [README](../README.md).

## The authority

Who may approve a state is decided once, at `ca create`. Whoever
approves reads what is approved: `ca approve` shows each slot's statement -
the CA, the authority, the bank, every PCR and its value, the key of
signed PCRs, the generation - and asks before it signs (`--yes` for
scripts). Neither the CA file nor assh.conf is trusted for it: root could
have edited a slot to read PCR 7 alone.

| | Key elsewhere (`--authority PUB`) | In the TPM, a PIN (`--authority-tpm`) | Once (`--authority-once`) |
|---|---|---|---|
| Approves | whoever holds the key, on any machine | whoever knows the PIN, at the device, in any boot state | at creation only, every slot; never again |
| Revocation | none: an old approval works whenever that state boots | a counter: `--next-generation` ends every older approval | nothing to revoke |
| Guessing | the key's own protection | the TPM's dictionary attack lockout | nothing to guess |
| Suits | an administrator of many machines, a build host, kira's signing key | one machine with its owner at it (safearch) | an image that never changes its boot path, with signed PCRs for updates |

Any of them can be combined with [signed PCRs](#pcrs-a-build-signs).

### A key elsewhere

Any RSA (2048, 3072, 4096 bits) or ECDSA (P-256, P-384) key; its private
key never comes to the machine.

```bash
# 1. The authority, once, off the machine
openssl ecparam -name prime256v1 -genkey -noout -out authority.key
openssl ec -in authority.key -pubout -out authority.pub

# 2. On the machine: the CA (slots from assh.conf, or flags)
assh ca create --out /etc/assh/os-ca.json --authority authority.pub --pcrs 0,7,11
# -> /etc/assh/os-ca.json.pub, and the known_hosts line

# 3. The statement of a state of a slot: the TPM's now (no --values), or one a server recorded
assh ca approve --ca /etc/assh/os-ca.json --slot 0 --values /run/assh/agent.pcrs.json --digest d.bin
# -> d.bin.statement (and d.bin, the digest alone)

# 4. Off the machine: read what it says, and sign it
assh ca sign --authority-key authority.key --statement d.bin.statement --signature d.sig

# 5. On the machine: add the approval
assh ca approve --ca /etc/assh/os-ca.json --slot 0 --values /run/assh/agent.pcrs.json --signature d.sig
```

- `ca sign` computes the digest from the statement it shows, not from
  bytes it cannot read, and refuses a statement for another authority.
  Signing `d.bin` with anything else (`openssl pkeyutl -sign -pkeyopt
  digest:sha256`) works too, but signs blind.
- With `--values`, steps 3 and 5 need no TPM: they run wherever a copy of
  the CA file is, and the file with the new approval goes back to the
  machine. Step 5 checks the signature before it saves.
- With the key at hand, `--authority-key authority.key` does steps 3 to 5
  in one, after showing the statement.

**Its approvals are never revoked.** Removing an approval from the file
revokes nothing: a copy of the file from before still works should the
machine boot that state again. To end an old state for good, make a new
CA, or use the authority in the TPM.

### In the TPM: a PIN, and revocation

Three things in the TPM, none of them secret outside it:

```
P  PIN index   NV counter at 0x01802913, its authorization value = the PIN.
               Written once when it is made, holding that value k for good.
               Its policy allows one more thing: a PIN change (NV_ChangeAuth).
A  authority   ECDSA P-256 key, made in the TPM, its wrapped copy in the CA
               file. Usable through PolicySecret(P) ; PolicyNV(P == k) ; Sign:
               the PIN, and no PCR condition.
G  counter     NV counter at 0x01802912, incremented through P - the PIN.
               Every approval names its value: PolicyPCR ; PolicyNV(G == n).
```

```bash
assh tpm da --new-lockout-auth --max-tries 3 --recovery 1800 --lockout-recovery 1800
assh ca create --out /etc/assh/os-ca.json --authority-tpm --pcrs 7,14   # the PIN twice
assh ca approve --ca /etc/assh/os-ca.json --slot 0,1      # this state, both slots; the PIN once
assh ca approve --ca /etc/assh/os-ca.json --slot 0,1 --values /run/assh/agent.pcrs.json --next-generation
assh ca pin --ca /etc/assh/os-ca.json                     # change the PIN
assh tpm da --ask-lockout-auth --reset                    # end a lockout
```

- **Use stays automatic.** While the PCRs hold a state approved for the
  counter's current value, `Issue` gets its certificate with no PIN. It
  reads G, which is noDA and needs no authorization.
- **`--next-generation`** increments G with the PIN, then A signs the new
  state for the new value: every approval of an older value, in every
  slot, stops working inside the TPM, and one put back into the file is
  refused too. Without it the new approval is added beside the others.
- **The PIN** is what a TPM takes as an authorization value: 6 to 32
  bytes, any values, the last not zero (the TPM drops trailing zeros). No
  hashing, no normalization. It is read from the terminal without echo, or
  from a file descriptor (`--pin-fd N`, every byte as it is: `printf
  '%s'`, not `echo`) - never from argv or the environment, never stored,
  never logged. The process locks its memory first and is not dumpable
  (`secret.LockProcess`, the workspace's go-tui-slim): nothing of the PIN or the lockout authorization reaches swap or a core file. Root
  stops if it cannot lock (a limit on locked memory without `CAP_IPC_LOCK`); a
  user, with the usual limit, goes on and is told. Whatever proves it runs in a salted HMAC
  session, whatever carries it is encrypted.
- **Wrong PINs** are counted by the TPM's dictionary attack protection, P
  being the only object here that is not noDA: guessed through A or
  through G, it is one counter. With `--max-tries 3 --recovery 1800`
  three wrong PINs lock it out, then one try per 30 minutes. During a
  lockout the right PIN is refused too; `Issue` is not affected. The
  parameters and the failure count are the TPM's, shared with every
  object that is not noDA (a volume unlocked with a TPM PIN, say).
- **The lockout authorization must be set**, and kept off the machine:
  without one any process may reset the lockout and try PINs without end.
  `ca create --authority-tpm` refuses a TPM without one. It is also what
  clears the TPM.
- **A PIN change** (`ca pin`) changes P's authorization value in place:
  the old PIN opens nothing afterwards, from any copy of any file; the CA,
  its approvals and the clients' line stay as they are.

### Once

`ca create --authority-once` (`ASSH_AUTHORITY_ONCE=yes`) makes the
authority in the TPM under the NULL hierarchy, has it approve every slot -
for the values the TPM holds, a recorded state (`--values`), or PCRs
calculated from their events (`--events PCR:EVENT`) - and flushes it; the
NULL hierarchy's seed is new at the next boot anyway. Nobody can approve
another state after: no PIN to guess, no key to steal, nothing root can
do. What the approvals do not cover gets a temporary key until the CA is
made again; with signed PCRs, updates need nothing. With `--open-events`
(`ASSH_CA_OPEN_EVENTS`) it certifies in the boot that made it as well
(see [The close: PCR 15](ARCHITECTURE.md#the-close-pcr-15)).

### PCRs a build signs

A slot can take some of its PCRs from a key elsewhere instead of from an
approval: the signature of systemd's build for PCR 11 of a unified kernel
image, one per boot phase (`systemd-measure sign`; the UKI's `.pcrsig`, on
the running system `/run/systemd/tpm2-pcr-signature.json`). The slot's
approval holds the other PCRs and the key; the key vouches for PCR 11:

```
PolicyPCR(11) ; PolicyAuthorize(the build's key)        the TPM checks the build's signature
; PolicyPCR(the slot's PCRs) ; PolicyNV(counter)         the approval, as any other
```

A new build carries its own signature, so the slot stays met after an
update and nobody approves anything. Settings:
`ASSH_CA_SLOT_<N>_SIGNED=11`, `ASSH_PCR_KEY` (`ca create --pcr-key`: the
key, PEM; RSA with 2048 bits, which every TPM checks), `ASSH_PCR_SIGNATURE`
(where `agent` and `serve` read the signatures). `ca approve` refuses a
slot whose key is not `ASSH_PCR_KEY`: the CA file could name any. Every image the key
signed meets the slot, an old one too.
