# aSSH: serving

The two ways to serve the host key: `assh agent` for OpenSSH's sshd, and `assh serve`, a privilege-separated SSH server of its own. Back to the [README](../README.md).

## Serving

At its start a server has the TPM make a new host key and the CA certify
it (`hostkey.Issue`), then closes the CA (PCR 15). The host key's authorization
value is in that process's memory alone (the process is not dumpable); the
key signs every key exchange of this boot, whatever the PCRs hold later.

### sshd's host key: `assh agent`

sshd keeps doing SSH; the agent signs for it.

```bash
assh agent --config /etc/assh/assh.conf   # what systemd/assh-agent.service runs
```

```
# /etc/ssh/sshd_config.d/assh.conf
Include /run/assh/sshd.conf
```

`systemd/assh-agent.service` starts it early (`Before=sysinit.target
sshd.service ssh.service`, `Type=notify`), ahead of anything else that
could ask the CA, and never restarts it: a restart within a boot would
find the CA closed. sshd can be restarted. It writes into its
directory (`--dir`, `ASSH_AGENT_DIR`, `/run/assh`):

| File | What it is |
|---|---|
| `agent.sock` | the ssh-agent socket; it answers `--uid` (root: sshd) alone, and signs, nothing else |
| `host.pub` | the host key's public key (`HostKey`) |
| `host-cert.pub` | the CA's certificate for it (`HostCertificate`); not there for a temporary key |
| `sshd.conf` | `HostKey`, `HostCertificate` (when certified), `HostKeyAgent`, `HostKeyAlgorithms` |
| `status` | for anyone to read (a login message, a prompt): `key=`, `certified=yes\|no`, then `slot=`, `key_id=`, `ca=` or `why=` |
| `agent.pcrs.json` | the PCRs every slot reads, as the boot's first start found them (`--state`) |

`HostKeyAlgorithms` is what the TPM signs in, the certificate's first. For
an RSA key that is rsa-sha2-256, and rsa-sha2-512 only where the TPM has
SHA-512 (never SHA-1's ssh-rsa): sshd asks the agent for the algorithm a
client picks, and a signature the TPM cannot make drops the connection.

A certificate's key ID names the slot it was certified through and that
slot's PCRs (`assh slot=1 pcrs=7 signed=11`, `assh slot=0 pcrs=0,2,4,7
signed=11`): a person sees in `ssh -v` ("Server host certificate")
whether the boot was approved exactly or through a looser slot. It is
information, signed with the rest; whoever must rely on the state checks
it themselves (a quote, an unlock that the TPM binds).

### A server of its own: `assh serve`

```bash
assh serve --ca ca.json --authorized-keys keys --listen :2222 \
    -- /usr/local/bin/unlock-menu          # run for each login, in a pseudo-terminal
assh serve --ca ca.json --authorized-keys keys --socket /run/myapp/session.sock
```

Only an interactive session is served: commands, subsystems and
forwardings are refused, and lines of `authorized_keys` with options in
front of the key are left out (the options are not honoured).

- **With a command** (after `--`) each login runs it, as `--user` or as
  assh runs, in a pseudo-terminal when the client asked for one (its size
  follows the client's window), with `ASSH_USER`, `ASSH_KEY` (the login
  key's fingerprint) and `ASSH_REMOTE` in its environment.
- **With `--socket`** each login is handed to the program listening there:
  a line of JSON first (`{"user", "key", "remote", "term", "cols",
  "rows"}`), then the session's bytes both ways.

The server is two processes of one program:

```mermaid
flowchart LR
  C["client"] -->|"TCP"| CH
  subgraph CH["unprivileged half (ssh-child)"]
    direction TB
    X["SSH protocol<br/>x/crypto/ssh"]
  end
  subgraph P["server (root)"]
    direction TB
    K["host key in the TPM"]
    S["sessions: command or socket"]
  end
  CH -->|"control socket: sign this key exchange"| K
  CH -->|"after a login: the session, SCM_RIGHTS"| S
```

The half that speaks SSH is started by the server with the listening
socket and one end of a control socket. It runs as a uid no one else has
([sandbox](LIBRARY.md#sandbox-confinement-on-every-thread)), in network, IPC, PID, mount and UTS namespaces of its own, and
before it reads a byte from the network takes from itself, on every thread
(`sandbox`): new privileges, being traced or read by another process of
its uid (not dumpable), memory that becomes executable, every file
(Landlock), and every system call but those on an allowlist (seccomp: what
a Go program needs for its threads and for what it holds open; no file
opened, no socket made, no memory file, no signal to another process, no
`clone` with a `CLONE_NEW*` flag). Where the kernel lacks one of these it
warns in the log and still serves. It
holds no host key - every signature is asked over the control socket - and
runs nothing: a login's shell becomes one end of a socket pair that it
relays. A compromise of the SSH code gets what a login gets, and no key.
Connections that have not logged in yet are limited so that no one host
keeps the others out: at most 2 from one source (an IPv4 address, an IPv6
/64); from 4 unfinished logins on, a new connection is dropped with a
probability of 30 %, rising to all at 8 (OpenSSH's `MaxStartups 4:30:8`);
10 seconds for the key exchange, 30 for the login. All four are keys in
assh.conf. 8 sessions at once. What the unprivileged half reports - with a
client's login name in it - is logged with every control character
escaped: no client forges a log line or reaches a terminal.
