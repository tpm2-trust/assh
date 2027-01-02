# aSSH: the Go library

The packages and their use from Go: `hostkey`, `server`, `agent`, `persist`, `sandbox`. Back to the [README](../README.md).

## The packages


| Package | What it is |
|---|---|
| `hostkey` | the CA in the TPM, its slots and the approvals of the PCR states it signs in, the per-boot host key and its certificate - or a temporary key when no slot certifies |
| `server` | an SSH server split in two: the half that speaks SSH runs as a uid no one else has, in namespaces of its own, confined by `sandbox`, and holds neither the key nor what a login leads to |
| `agent` | an ssh-agent socket that lends the host key to OpenSSH's sshd (`HostKeyAgent`) |
| `config` | assh.conf: every setting in one `KEY=VALUE` file |
| `tpmadmin` | what the TPM itself holds for an authority with a PIN: the PIN, the dictionary attack parameters, the lockout authorization |
| `persist` | NV indices and EFI variables, written and removed one way for every program built on aSSH |
| `sandbox` | what a process that parses outside input takes from itself, on every thread; a uid for it that no one else has |
| `cmd/assh` | the command ([COMMANDS.md](COMMANDS.md)) |

## The library

`hostkey` works without `server`, `server` takes any `ssh.Signer`, and
`agent` lends any signer.

```go
ca, _ := hostkey.LoadCA("efi:AsshCA")          // or a file
tpm, _ := transport.OpenTPM("/dev/tpmrm0")
hk, err := hostkey.Issue(tpm, ca, hostkey.IssueOptions{
	Open: func() (transport.TPMCloser, error) { return transport.OpenTPM("/dev/tpmrm0") },
})
if hk.Temporary != nil {                    // no slot certified
	log.Printf("temporary host key %s: %v", hk.Fingerprint(), hk.Temporary)
}
hostkey.Close(tpm)                          // PCR 15: no certificate after this, until the next boot

ln, _ := net.Listen("tcp", ":2222")
srv, err := server.Start(server.Options{
	Listener:       ln.(*net.TCPListener),
	HostKey:        hk.SSH(),               // the certificate and the key in the TPM
	AuthorizedKeys: keys,                   // server.ParseAuthorizedKeys
	Command:        func() *exec.Cmd { return exec.Command("/proc/self/exe", "ssh-child") },
	Session:        func(s *server.Session) { go handle(s) },   // or server.RunCommand
})
// and in main(): if os.Args[1] == "ssh-child" { server.ChildMain() }
```

A CA with an authority elsewhere, two slots, slot 0 with PCR 11 signed by
the build's key:

```go
signed, _ := hostkey.NewSigned([]int{11}, buildKey)
ca, _ := hostkey.CreateCA(tpm, authorityPub, hostkey.CAOptions{Type: hostkey.P256, Bank: hostkey.SHA256,
	Slots: []hostkey.SlotSpec{{Number: 0, PCRs: []int{0, 2, 4, 7}, Signed: signed}, {Number: 1, PCRs: []int{7}, Signed: signed}},
	Use: "myapp"})                              // PCR 15 extended: it signs from the next boot on
d, _ := ca.ApprovalDigest(0, values)        // sign d elsewhere, then:
ca.AddApproval(0, values, sig)              // or ca.Approve(signer, 0, values) with the key at hand
ca.Save("efi:AsshCA")
```

With the authority in the TPM (the PIN is a callback, asked when the TPM
needs it), or once:

```go
ca, _ := hostkey.CreatePINCA(tpm, hostkey.PINCAOptions{CAOptions: opts, PIN: askPIN})
ca.NextGeneration(tpm, askPIN)              // older approvals stop working
a, _ := ca.TPMAuthority(tpm, askPIN)        // a crypto.Signer
ca.Approve(a, 0, values)
tpmadmin.ChangePIN(tpm, ca, askOldPIN, askNewPIN)

ca, _ = hostkey.CreateOnceCA(tpm, opts, values) // every slot approved, the authority gone
hostkey.RemoveCA(tpm, "efi:AsshCA", hostkey.Handles{}) // the CA and its indices, where they are aSSH's
```

### persist: what is kept outside a file

NV indices and EFI variables are written and removed one way within aSSH;
kira uses it for NV indices, safearch's scripts reach aSSH's variables
through `assh efivar`. EFI variables go through the workspace's `go-uefi-slim`
module (`efivar`: the standard library and x/sys alone; the submodule
`go-uefi-slim/`):

- **Only what is provably one's own is removed.** `persist.RemoveNV(tpm,
  handle, ours)` takes an index only when `ours` says so:
  `persist.Defined(public area)` - the attributes, size and policy its
  owner defines, for an index whose template is its owner's alone;
  `persist.Shaped` without the policy; `persist.Named(name)`, the Name of
  the very index. Anything else at the handle is left,
  `persist.ErrNotOurs`. `persist.Any` is for a removal a person asked for,
  having seen what is there (`ca remove --force`).
- **Absent is not an error.** A removal reports whether something went.
- **An EFI variable is written in place, in one write, never removed
  first** (`persist.WriteVar`): efivarfs replaces it whole, so a crash
  leaves the old value or the new one, never none. The immutable mark is
  lifted for a write and put back, whether the write succeeded or not. An
  empty value is refused (efivarfs would remove the variable).
  `persist.ReadVar` (whatever the attributes), `persist.RemoveVar`;
  `efi:NAME` is aSSH's GUID, `efi:NAME-GUID` another vendor's.

### sandbox: confinement on every thread

`sandbox.Apply(sandbox.Policy{ReadBeneath: dirs})` confines the calling
process for the rest of its life: no new privileges, not dumpable (no
other process of its uid traces it or reads its memory), no memory that
becomes executable (`PR_SET_MDWE`), no file but beneath `dirs` (Landlock;
none with an empty policy), and no system call but those on an allowlist
(seccomp).

The allowlist is what a Go program needs to run its threads and to read
and write what it already holds open; every other call answers `ENOSYS`,
as a kernel without it would, so an unexpected one fails the call and not
the process. A policy adds to it: `ReadBeneath` the calls that open and
list files (never to write: `openat` with write access or creation is
`EPERM`), `Sockets: []int{unix.AF_BLUETOOTH}` the making of sockets of
those address families, with bind, connect and ioctl. Some calls are
allowed by an argument alone: `clone` without a namespace, `kill` and
`tgkill` to the process itself (the Go runtime signals its own threads),
`socketpair` for `AF_UNIX`. A new Go version that needs another call shows
in the tests, which run the confined halves under the filter.

`Apply` returns a `Result`: what it took (`NoExecMemory`, `LandlockABI`,
`Seccomp`), `String()` for the log, and `Missing()` - what this kernel did
not take, with the reason. A kernel without Landlock, seccomp or MDWE, or
one that refuses the filter, is no error: what is there holds, the
description says `WARNING, not confined in full`, and the caller goes on
(the owner's decision: a server that does not come up is the greater
harm).

prctl, Landlock and seccomp act on the thread that asks, and a Go program
runs on several from its start: each step is taken on every thread
(`syscall.AllThreadsSyscall`, seccomp's TSYNC). A program built with cgo
cannot do that and gets an error. It is the second line: the parent
starts the process without root, in namespaces of its own (as `server`
does); this is what the process then takes from itself.

`sandbox.ClaimUID(range, dir)` gives that parent a uid for the process
that no one else has: the first of the range (`sandbox.DefaultUIDs`,
`0x7FFE0000-0x7FFEFFFF`, above every range systemd hands out) that no
user or group database names and no process runs as, held by a lock file
in `dir` (`/run/assh/uid`) until `Release` - so two servers never share
one. `server` uses it, and falls back to nobody (65534) when none is free.
Sharing nobody would let every other nobody process signal the confined
one.
