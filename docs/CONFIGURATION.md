# aSSH: configuration

assh.conf, every key and its flag. Back to the [README](../README.md).

## assh.conf: every setting in one file

Every flag that says how a CA, a host key or a server is set up has a key
in `assh.conf` (package `config`): `KEY=VALUE` lines, `#` comments, values
quoted when they hold spaces, each key once. Every command takes `--config
FILE` and reads `/etc/assh/assh.conf` when it is there and none is named;
a flag given on the command line wins over the file.

```
# /etc/assh/assh.conf
ASSH_CA=efi:AsshOSCA
ASSH_CA_SLOT_0=0,2,4,7,8,9
ASSH_CA_SLOT_1=7,8,9
ASSH_AUTHORITY=/etc/assh/authority.pub
ASSH_PRINCIPALS=host.example,192.0.2.10
```

| Key | Flag | Default |
|---|---|---|
| `ASSH_TPM` | `--tpm` | `/dev/tpmrm0` |
| `ASSH_CA` | `--ca`, `ca create --out` | - (a file, or `efi:NAME`) |
| `ASSH_CA_TYPE`, `ASSH_CA_BANK` | `ca create --type` (`p256`, `rsa2048`, or a list in order of preference, `rsa2048,p256`: the first the TPM takes), `--bank` (`sha256`, `sha1`, `auto`) | `p256`, `sha256` |
| `ASSH_CA_SLOT_<N>` | `ca create --pcrs` (slot 0) | slot 0 `0,7` |
| `ASSH_CA_REF` | `ca create --ref` | `assh` |
| `ASSH_AUTHORITY`, `ASSH_AUTHORITY_TPM`, `ASSH_AUTHORITY_ONCE` | `ca create --authority`, `--authority-tpm`, `--authority-once` (`yes`/`no`) | - |
| `ASSH_CA_OPEN_EVENTS` | `ca create --open-events` (comma-separated; with `--authority-once` alone): the CA open at what these events make PCR 15 from zero, left open in the creating boot | none: open at zero, closed at the creation |
| `ASSH_CA_SLOT_<N>_SIGNED`, `ASSH_PCR_KEY`, `ASSH_PCR_SIGNATURE` | PCRs of slot N a key signs, `ca create --pcr-key` (PEM), its signatures (systemd's JSON) | - |
| `ASSH_PIN_HANDLE`, `ASSH_COUNTER_HANDLE` | `--pin-handle`, `--counter-handle` | `0x01802913`, `0x01802912` |
| `ASSH_HOSTKEY_TYPE`, `ASSH_PRINCIPALS`, `ASSH_KEY_ID` | `--key-type` (as `ASSH_CA_TYPE`, a list too), `--principals`, `--key-id` | `p256`, `*`, `assh` |
| `ASSH_STATE` | `--state` | the command's own |
| `ASSH_LISTEN`, `ASSH_AUTHORIZED_KEYS`, `ASSH_USER`, `ASSH_SOCKET` | `serve --listen`, `--authorized-keys`, `--user`, `--socket` | `:22` |
| `ASSH_CHILD_UIDS` | `serve --child-uids` | `0x7FFE0000-0x7FFEFFFF` |
| `ASSH_MAX_STARTUPS`, `ASSH_STARTUPS_PER_SOURCE` | `serve --max-startups` (`start:rate:full`, or one number), `--startups-per-source` | `4:30:8`, `2` |
| `ASSH_KEX_TIMEOUT`, `ASSH_LOGIN_TIMEOUT` | `serve --kex-timeout`, `--login-timeout` (Go durations) | `10s`, `30s` |
| `ASSH_AGENT_DIR`, `ASSH_AGENT_UID` | `agent --dir`, `--uid` | `/run/assh`, `0` |

Nothing in it is secret, and nothing in it is trusted: it says what the
CA should look like, and the TPM checks the CA and its approvals. No PIN
goes into it. Other programs read and write the same file through
`config.Load`, `config.Write` (keeps comments and unknown lines) and
`Config.Match` (what every command applies); kira keeps its SSH
server's settings in one.
