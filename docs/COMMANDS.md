# aSSH: commands

Every subcommand of `assh`, one line each; `assh help` gives every flag. Back to the [README](../README.md).

## Commands

`assh help` gives every flag. Every command takes `--config FILE` and
`--tpm PATH`.

| Command | What it does |
|---|---|
| `ca create` | makes the CA in the TPM with its slots, its open value of PCR 15 (PCR 15 extended in this boot; `--open-events` with `--authority-once`), and its authority: `--authority PUB`, `--authority-tpm` (asks for the new PIN), `--authority-once`; prints the known_hosts line |
| `ca show` | the CA, its slots and approvals, the known_hosts line; with the TPM: the counter's generation, whether the CA is open (PCR 15) and signs now, the dictionary attack state |
| `ca approve` | approves a state for slots (`--slot N[,N...]`, default every slot): the TPM's now, `--values FILE`, `--events PCR:EVENT`; with the PIN (`--next-generation`, `--redefine-counter`), or a key elsewhere (`--authority-key`, `--digest`, `--signature`); shows the statement and asks (`--yes`) |
| `ca sign` | where the key is: signs what a statement says (`--authority-key`, `--statement`, `--signature`) |
| `ca pin` | changes the PIN (`--pin-fd`, `--new-pin-fd`) |
| `ca remove` | the CA and its PIN index and counter; `--force` for leftovers at aSSH's handles |
| `tpm da` | the TPM's dictionary attack parameters, `--reset`, the lockout authorization (`--new-lockout-auth`, `--ask-lockout-auth`, `--lockout-auth-fd`) |
| `tpm sha1` | the active banks; `--allow`, `--forbid` |
| `efivar get NAME`, `set NAME VALUE` / `set --file FILE NAME`, `rm NAME` | an EFI variable, aSSH's (`NAME`) or another vendor's (`NAME-GUID`), the way `persist` does it |
| `serve` | an SSH server of its own ([SERVING.md](SERVING.md#a-server-of-its-own-assh-serve)) |
| `agent` | an ssh-agent for sshd ([SERVING.md](SERVING.md#sshds-host-key-assh-agent)) |
| `close` | extends PCR 15 (`assh-close`), nothing else: every CA closed until the next boot; the unit's `ExecStopPost=` |

`ASSH_EFIVARS` in the environment points every command at another
directory than efivarfs (tests).
