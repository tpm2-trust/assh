# PLAN: Strix's findings in aSSH (`fix/strix-findings`)

Status: **implemented** on `fix/strix-findings`; open: kira's `make test-all` and safearch's
`tests/run.sh` against the pin (step 11).

## Goal

Three findings of the Strix scans (assh run 46507066832; the copies in safearch's 46511759480
and kira's 46523925177), all in current `dev` (fc4a0f6):

1. **MEDIUM: an early failure of `serve` leaves the CA open.** `serve` (and `agent` outside its
   unit) returns before `h.issue` on a missing or empty `authorized_keys`, an unknown `--user`,
   an `assh.conf` that does not parse, a bad `--listen` value's checks; `flag.ExitOnError` exits
   the process on an unknown flag. The close (`CloseOnSignal`, the deferred `closeCA`) exists
   only inside `issue`: PCR 15 stays open for the boot, and a later `serve` in the same boot
   gets its host key certified (shown on swtpm). Breaks "every way out of `agent`/`serve`
   closes it".
2. **MEDIUM: one host locks out SSH before login (TODO-SEC P2-7).** 8 pre-login slots for
   everyone, 30 s each, no limit per source (`server/child.go:43-44, 247, 268`).
3. **MEDIUM: log injection from the client (TODO-SEC P3-18).** The login name (and channel and
   request types) go into the log raw: `\n` forges lines, `\x1b[` reaches a terminal
   (`child.go:152, 278, 283, 332, 338`; `server.go:278` passes the child's text on;
   `Session.String`, `cmd/assh/serve.go` "session of"). kira's boot log shows it
   (`sshscreen`).

## Steps

The close (1):

- [x] 1. `serve` and `agent` take the close from their first line: the TPM's path is resolved
      first (`--tpm` from the arguments, else assh.conf, else the default - as `close` does, an
      assh.conf that does not parse still gives a path), `hostkey.CloseOnSignal` starts there,
      and a deferred close runs on every way out unless `issue`'s own close has run. `issue`
      takes the guard from its caller instead of starting one.
- [x] 2. Their flags parse with `flag.ContinueOnError`: an unknown flag (and `-h`) is an
      error returned through the close, not `os.Exit`.
- [x] 3. Tests in `cmd/assh/close_test.go` (swtpm, `TestClosedOnError`'s harness): `serve` with
      a missing and an empty `authorized_keys`, an unknown flag, an unknown `--user`, an
      assh.conf that does not parse; `agent` with an unknown flag - each leaves the CA closed.

Pre-login (2), as TODO-SEC P2-7 proposes:

- [x] 4. At most 2 pre-login connections per source (IPv4 address, IPv6 /64).
- [x] 5. From 4 of 8 pre-login connections on, a new one is dropped with a probability rising
      to 1 at 8 (OpenSSH's `MaxStartups 4:30:8`).
- [x] 6. 10 s for the version and key exchange, 30 s from the start for the login: the
      deadline is moved when the first authentication callback runs (the key exchange is done
      by then).
- [x] 7. Tests in `server`: 8 idle connections from one address leave a login from another
      possible; a third pre-login connection from one source is closed; an idle connection
      that never finishes the key exchange is closed after 10 s (the limit a var for the test).

The log (3), as TODO-SEC P3-18 proposes:

- [x] 8. The parent writes the child's text through one function (`server`, unexported) that
      escapes every control character and every non-printable rune (`\n`, `\x1b`, ...) and
      keeps the rest: the child is untrusted, so the parent does it, for every "log" message.
      `Session.String` quotes the user name (`strconv.Quote` when it needs it): kira's and
      `serve`'s "session of" lines.
- [x] 9. Tests: a login name with `\n` and `\x1b[` comes out escaped in `Options.Log`, and in
      `Session.String`.

Then:

- [x] 10. TODO-SEC.md: P2-7 and P3-18 done; README if it states the limits.
- [ ] 11. aSSH's tests (`go test ./...`, swtpm); kira's `make test-all` against it (`go.work`);
      `../pin assh`; safearch's `tests/run.sh`.

## What breaks

Nothing to redo. `serve`/`agent` with a bad flag exit with 1 (an error, after the close)
instead of 2; `-h` closes the CA too (with no TPM at the path, it waits up to a minute for one,
as every start does). A host gets at most 2 unfinished logins at once, and 10 s for the key
exchange. Log lines show control characters escaped.

## Decisions

- `-h` of `serve`/`agent` closes as every other way out (the owner); it exits 0.
- The limits are keys in assh.conf (the owner): `ASSH_MAX_STARTUPS` (`4:30:8`),
  `ASSH_STARTUPS_PER_SOURCE` (`2`), `ASSH_KEX_TIMEOUT` (`10s`), `ASSH_LOGIN_TIMEOUT` (`30s`);
  `serve --max-startups`, `--startups-per-source`, `--kex-timeout`, `--login-timeout`;
  `server.Options.Limits` (zero: the defaults), so kira passes its assh.conf's.

## Found along the way

- `agent`'s `TestAgentSigns` fails in the workspace (`go.work`): x/crypto 0.59 (kira's)
  refuses a certificate without principals; with aSSH's own 0.57 (`GOWORK=off`) it passes.
  Not this branch's; to fix with the x/crypto move.

---

# PLAN: `ca remove` removes a CA variable it cannot read

Status: **done**, `go test ./...` passes.

## Goal

`RemoveCA` parses the CA before removing it, so a CA of another file version or a damaged one
can't be removed: `ca remove`, and with it safespace's `identity clear`, fail with "create the
CA again".

## Steps

- [x] 1. `hostkey.RemoveCA`: a read failure stays an error. Content that does not parse, in a
      variable of aSSH's vendor GUID: remove the variable, and the indices at the handles given
      (or the defaults), by their definition, as with no file.
- [x] 2. A plain file, or a variable of another GUID, that does not parse: still refused, the
      error says what to do. The path may not be a CA at all (`--ca /etc/passwd`, `efi:PK-...`).
- [x] 3. Tests in `hostkey/remove_test.go`: another version and damaged content in a variable
      removed, indices too; a plain file and another GUID left; a foreign index left.
- [x] 4. README `ca remove`; `../pin assh`; safearch's `tests/run.sh` and kira's
      `make test-all` against it.

## What breaks

Nothing to redo. `ca remove` now removes an unreadable aSSH variable where it refused before.

---

# PLAN: the close is PCR 15 in the CA's own policy; no window index

Status: **implemented** (2026-11-01) on `feat/close-pcr15`, the variant chosen of three
(the workspace's PLAN.md); VM test PASS on Arch and Debian. kira's side is in its PLAN.md.

- [x] The close is PCR 15 in the CA's policy (below).
- [x] `openTPM` waits for a TPM that is not there or does not answer yet: at least 3
      attempts within 5 s (`openAttempts`, `openWait`), as kira's `tpmdev.Open`.
- [x] E2. `hostkey.Close` is a ladder, each step read back: PCR 15 twice, the kill switch
      (`shEnable`, `ehEnable`, `phEnable` last, the platform's authorization random first), PCR 7;
      `CloseResult` says how, `*CloseError` whether the TPM answers; `assh close` prints it.
      Tests on swtpm through a wrapper that refuses or redirects commands, `TestCloseAcrossSuspend`.
- [x] E4. `hostkey.Close` appends systemd-pcrextend's record to
      `/run/log/systemd/tpm2-measure.log` where the directory is there (format captured from
      systemd 262 against swtpm: RS-JSON-LF, one record with every bank's digest - not one
      line per bank; flock, sticky bit during the extend). Tests: replaying the records
      gives the register in each bank; the record's bytes; no directory; a refused extend;
      a symlink.
- [x] F1. README examples: `0,2,4,7+11` / `7+11` and the GRUB pair.

## Goal

The CA closes by an extend of PCR 15, and the CA's own policy - not an approval - reads it:

```
CA policy = PolicyAuthorize(authority, ref) ; PolicyCommandCode(Sign) ; PolicyPCR(15 == open value)
close     = TPM2_PCR_Event(15, "assh-close")        (systemd-pcrextend's digest of the word)
```

W (the window index), `--window-handle`, `--window-open`, `ASSH_WINDOW_HANDLE`,
`ASSH_WINDOW_OPEN` go. The open value is zero; a CA made once may take it from events
(`--open-events`, `ASSH_CA_OPEN_EVENTS`: what an initrd measures into PCR 15 before the
agent), and only that CA is left open in the boot of its creation.

## Steps

- [x] 1. `hostkey/close.go`: `ClosePCR`, `CloseEvent`, `Close(tpm)` (PCR_Event, every bank),
       `CA.OpenValue` (file format 5), `CA.IsOpen`, `ErrClosed`; the gate in `caPolicyFor`
       and in the signing session (`PolicyPCR` with the digest: TPM_RC_VALUE is `ErrClosed`).
- [x] 2. Creation: `CreateCA`/`CreatePINCA` extend PCR 15 (closed at creation);
       `CAOptions.OpenEvents` for `CreateOnceCA` alone; W, its definition and removal gone
       (`Handles.Window`, `RemoveCA`, `ca remove --force`).
- [x] 3. Command: `close` extends PCR 15 and needs no CA file or assh.conf; `agent`/`serve`
       close on every way out; `ca create --open-events`; `ca show` reads PCR 15.
- [x] 4. Tests: closed at creation; after `Close` no signature for a slot without PCR 15
       nor for one approved for PCR 15 after the close (the TPM refuses, past the
       software's check); the close event's value; SHA-1 bank; a failing close is an error
       (no TPM, a refused extend); open events; the file's open value checked against the
       key's policy; the command's close on every error path and without a TPM.
- [x] 5. README, AGENTS.md, HISTORY.md, the unit's comments.

## What breaks

- Every CA is made again (format 5, another policy); clients need the new line.
- `ASSH_WINDOW_HANDLE`, `ASSH_WINDOW_OPEN`, `--window-handle`, `--window-open`, `close --ca`
  are gone. The index W at 0x01802915 stays in TPMs that had one: `ca remove --force` no
  longer knows it (NV handle; remove it by hand: `tpm2_nvundefine 0x01802915`).
- A slot that reads PCR 15 is approved for what PCR 15 holds at the server's start (zero);
  `ca approve` without `--values` in the boot of the creation reads it after the close.

# PLAN: EFI variables through the workspace's go-uefi-slim module

Status: **done in aSSH** (2026-10-30), uncommitted. The workspace plan (`../PLAN.md`, "a UEFI
package of our own") has the module; this is aSSH's part.

## Goal

`persist` keeps its API (`IsVar`, `VarPath`, `ReadVar`, `WriteVar`, `RemoveVar`, `VarDir`,
`VarPrefix`, `VarGUID`). Underneath, `github.com/tpm2-trust/go-uefi-slim/efivar` reads, writes and
removes: the standard library and x/sys alone. go-uefi was tried and left: upstream did not
take the fork's changes, and it cost 422 KB and three modules.

## Steps

- [x] 1. The go-uefi-slim module as the submodule `go-uefi-slim/` (URL github.com/tpm2-trust/go-uefi-slim), with a
       `replace` in go.mod; `go.work` uses the workspace's checkout.
- [x] 2. `persist/efivar.go` on `efivar.Store{Dir: VarDir}`. The name check (letters,
       digits, _ and -) stays aSSH's.
       - New: the immutable mark is put back after a failed write.
       - New: an empty write is refused (TODO-SEC P3-14, both items).
- [x] 3. Tests:
       - `TestVars`, plus a firmware variable with other attributes and the empty write
         refused;
       - `go test -count=1 ./...` passes, also with `GOWORK=off`.
- [x] 4. README (persist, clone with submodules), TODO-SEC, HISTORY.
- [ ] 5. kira's suite against it; safearch's `tests/run.sh` after `./pin assh` (its
       build needs the submodule: `--recurse-submodules`).

# PLAN: the window W alone; a window left open for a creation by `--authority-once`

Status: **aSSH done** (2026-10-30), uncommitted. aSSH first; kira and safearch follow after the
owner is told.

## Goal

- W is the window, everywhere: nothing else closes a CA, and no PCR is extended at the
  close. `--close-pcr` / `ASSH_CLOSE_PCR` go.
- An opt-in for a CA made where nothing untrusted runs before `agent` closes the window
  (safearch's initrd): `ca create --window-open` / `ASSH_WINDOW_OPEN=yes` makes W without
  locking it, so the CA certifies in the boot that made it.

## Steps

- [x] 1. `CAOptions.WindowOpen`: `CreateOnceCA` alone takes it; `CreateCA` and
       `CreatePINCA` refuse it (their approvals come later, in a running system: an open
       window would sign for any root process). `defineWindow` locks W unless asked.
- [x] 2. `ca create --window-open`, `ASSH_WINDOW_OPEN` (refused without
       `--authority-once`); the message says the window is open until `agent`/`serve`
       closes it.
- [x] 3. `--close-pcr`, `ASSH_CLOSE_PCR`, `Config.ClosePCR` and the extend at the close
       go; `hostkey.ExtendPCR` moves to the tests (`swtpmtest.Extend`).
- [x] 4. Tests: a once-CA with the window open signs in the creating boot until closed;
       `CreateCA`/`CreatePINCA` with it refused; `ca create --window-open` without
       `--authority-once` refused; `ASSH_CLOSE_PCR` an unknown key.
- [x] 5. README (flag, key table, security), AGENTS.md (the window rule's one exception),
       HISTORY.md (the close PCR).
- [x] 6. `go test -count=1 ./...` (passes); then tell the owner what kira and safearch need.

## What breaks

- `ASSH_CLOSE_PCR` in an assh.conf is an unknown key: kira writes it (to be removed
  there, with PCR 15 dropped from its default slots), safearch does not.
- `hostkey.ExtendPCR` is gone: kira's code screen calls it (removed there).

## Decisions (2026-10-30)

1. The opt-in only with `--authority-once`.
2. `--close-pcr` removed entirely.
3. kira drops PCR 15 from its default slots (after aSSH, once the owner is told).

---

# PLAN (done): security fixes, P1

Status: **implemented** (2026-10-29); the VM runs are to come. From the security review of
4f0ddf1; P2, P3 and the info items are in TODO-SEC.md.

Decided (2026-10-29): new CAs are acceptable; the unprivileged half keeps nobody unless a
user can be chosen safely that nobody else uses; P1 first, as its own merge.

## Goal

Close the five P1 findings, each with a test that fails before the fix:

| # | Finding |
|---|---|
| 1 | the window stays open when `agent`/`serve` fail before they close it |
| 2 | `ca remove` undefines NV indices an untrusted CA file names |
| 3 | seccomp lets `clone`/`clone3` make namespaces |
| 4 | the unprivileged half is dumpable, and shares its uid with every other `nobody` |
| 5 | the authority signs what an untrusted CA file and assh.conf say; the window is only as good as the approval |

## How each is fixed

### P1-5: the window and the command in the CA's own policy (a new CA format)

Today the window is a PCR every slot must read: the approval carries it, so an approval of
a slot without it - made from an edited file - signs after the window. The fix takes the
window out of the approvals and into the CA's policy, which is fixed at creation and which
nothing in a file can change.

**W, the window index.** Every CA gets an NV index of its own (default `0x01802915`,
`ASSH_WINDOW_HANDLE`):

```
W  NV counter, TPMA_NV_READ_STCLEAR, AuthRead + AuthWrite with an empty authValue, NoDA.
   Incremented once at ca create: its value v is in the CA file.
```

```
CA policy = PolicyAuthorize(A, ref) ; PolicyCommandCode(TPM2_Sign) ; PolicyNV(W == v)
```

- **Closing** is `TPM2_NV_ReadLock(W)`: from then on PolicyNV fails (`TPM_RC_NV_LOCKED`),
  whatever an approval says, until `TPM2_Startup(CLEAR)` - the next boot. A resume from
  S3 (Startup STATE) keeps the lock, as it keeps a PCR.
- **No clone reopens it.** Undefined and defined again alike, W has its Name back but its
  first value lands above every value a counter had (the rule P already relies on): never
  v again. Root can increment or delete W - the CA then signs nothing: a denial of
  service, never a way in, like deleting the CA.
- **PolicyCommandCode(Sign)**: in an approved state the CA signs and does nothing else
  (no Certify, Quote, ...). After PolicyAuthorize, so it is the CA's, not the approval's.
- **`AdminWithPolicy`** on the CA and on A: the ADMIN role goes through the policy too,
  not an empty password (an info item, taken with the format change).
- **Slots no longer need the window PCR.** `ASSH_CA_WINDOW` and the "every slot reads the
  window" rule go. `--close-pcr`/`ASSH_CLOSE_PCR` stays as an extra: a PCR extended at
  the close for others that bind to it (kira's PCR 15 event; safearch's combination
  in PCR 15 stays a slot's PCR as before).

**What the owner signs is shown.** The window is now safe from the file; the selection is
not: root can edit slot 0 to read PCR 7 alone, and an approval of it certifies any OS
booted under the same Secure Boot keys (before the close).

- `ca approve` prints, before it asks for the PIN or signs: the CA's fingerprint, slot,
  bank, each PCR and its value, the signed key's fingerprint, the generation - and, on a
  terminal, asks to confirm (`--yes` for scripts).
- `--digest` writes a **statement** (JSON: the same fields) beside the digest, and a new
  `assh ca sign --authority-key KEY --statement FILE --signature OUT` - run where the
  key is - computes the digest from the statement itself, shows it, and signs. The
  opaque `d.bin` + `openssl pkeyutl` path stays possible but is no longer the documented
  one.
- `ca approve` refuses a slot with signed PCRs whose key is not `ASSH_PCR_KEY`.

A PIN typed into a root-controlled system is lost anyway (README); the statement is the
defence for a key elsewhere, and a check for the owner at the device.

**API (kira follows):** `CAOptions.Window` becomes `WindowHandle`;
`hostkey.Close(tpm, pcr, event)` becomes `ca.Close(tpm)` (lock W) plus
`hostkey.ExtendPCR(tpm, pcr, event)` for the extra; `CA.Window` goes;
`RemoveCA` removes W too. kira's `remote_hostkey.go`, `sshscreen/hostkey.go`,
`remote_assh.go` and their tests change with it.

**Tests (swtpm):** after `Close` the CA signs nothing in an approved state; after a
reboot (`Startup CLEAR`) it signs again; W undefined and redefined alike: nothing; an
approval of a slot without PCR 15 still stops at the close; PolicyCommandCode: `Certify`
with the CA in an approved session fails; `ca sign` and `ca approve --digest` agree.

### P1-1: the window closed on every exit

- `issue` and `noCA` open the TPM first and `defer` the close: whatever returns - a bad
  key type, an unreadable CA file, a TPM error at ReadPCRs - W is locked (and the extra
  PCR extended) before the process exits.
- Which W: the CA file's when it loads; otherwise the one assh.conf names, or the default
  handle - locked only when it has W's shape (`persist.Shaped`), so a foreign index at
  that handle is never read-locked.
- An unparsable assh.conf: the default handle, as above, then the error.
- **The TPM does not open**: wait for `/dev/tpmrm0` to appear (a state, with an upper
  bound), then fail. And a new `assh close [--config]` - lock W, extend the extra PCR,
  nothing else - which the unit runs as `ExecStopPost=`: systemd runs it after every
  exit of the agent, a failed one included.
- Window PCR restricted to 0-15 (the DRTM PCRs 17-22 can be reset; info item).

**Tests:** for each error path (bad type, garbage CA file, CA file missing without
slots, TPM fault injected after open) the CA cannot sign afterwards; `assh close` on a
machine without a CA does nothing and is no error.

### P1-2: `ca remove` removes only what is provably aSSH's

The NV public areas in the file are no proof: a public area must have aSSH's shape **and**
the Name the TPM reports.

- **P**: equal to `written(pinIndexPublic(h))` - its policy is a constant.
- **G**: equal to the counter template whose policy is computed from P's Name and k: so
  only a counter that belongs to an aSSH PIN index goes. Without a file, k is read from P
  (`OwnerRead`) after P passed its own check.
- **W**: equal to W's template.
- Each with `persist.Shaped(template)` combined with `persist.Named` (a new
  `persist.All(...)`), so `persist` keeps its rule in one place.
- **`--force`**, for what a previous installation left at aSSH's handles (an index of
  another format, a CA file lost): removes the index at each of aSSH's handles - the
  defaults and those assh.conf or the flags name (P, G, W), never a handle a CA file
  names - whatever its shape. Each index is shown first (handle, attributes, size,
  Name) and removed after a confirmation on the terminal (`--yes` for scripts).

**Tests:** a CA file whose PIN entry names a foreign owner index: that index stays; a
foreign 8-byte counter with the generic attributes at the counter handle, without a file:
stays; aSSH's own P, G, W: removed.

### P1-3: no namespaces through `clone`

In the seccomp filter, before the deny list:

- `clone3` -> `ENOSYS`: its flags are in memory the filter cannot read; Go's runtime makes
  threads with `clone` and falls back from `clone3` on ENOSYS.
- `clone` with any of `CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET`
  (mask `0x7E020000`; `CLONE_NEWTIME` exists only for clone3/unshare) -> `EPERM`, by
  `BPF_JSET` on the low word of args[0] (amd64 and arm64 alike).

**Tests:** after `Apply`, a raw `clone(CLONE_NEWUSER|SIGCHLD)` fails with EPERM, `clone3`
with ENOSYS, goroutines that need new threads still run. kira's `gate-child` suite
runs against it.

### P1-4: not dumpable, and a uid of its own

- **`PR_SET_DUMPABLE 0`** in `sandbox.Apply` (process-wide): another process of the same
  uid can no longer ptrace it or read its `/proc/<pid>/mem`, `environ`, `fd` - the attack
  path. Test: `/proc/self/status` says `0` after Apply; a ptrace attach from a second
  process of the same uid fails.
- **A uid nobody else uses**, chosen per start (`server.Options.UID` 0 = choose):
  1. from a range, `ASSH_CHILD_UIDS` (default `0x7FFE0000-0x7FFEFFFF`: above every range
     systemd hands out - DynamicUser 61184-65519, containers 524288-1879048191 - and below
     2^31, so nothing treats it as negative);
  2. a candidate is taken only when no user database names it (`os/user.LookupId`),
     no process runs with it (every `/proc/<pid>/status` Uid line), and assh's own lock
     file for it, `/run/assh/uid/<uid>`, is held with `flock` by this server for the
     child's life - so two assh servers never share one;
  3. gid the same number, no supplementary groups, as now;
  4. no free candidate, no writable `/run/assh`: nobody (65534), logged.
  The child owns no file and makes none (Landlock), so a uid that no account names is no
  loss. What sharing nobody left - signals from other nobody processes (SIGSTOP: a denial
  of service) - is gone with it.
  Tests: two servers at once get different uids; a uid in the range already used by a
  process is skipped; a full range falls back to nobody.

## Steps

- [x] 1. P1-3 and P1-4 (sandbox, server): small, independent, tests
- [x] 2. P1-5: W, the new CA policy, `AdminWithPolicy`, `Close`, statement and `ca sign`,
       confirmation; format version up (an older CA file: "create the CA again")
- [x] 3. P1-1 on top of it: deferred close, `assh close`, the unit's `ExecStopPost=`
- [x] 4. P1-2: P, G, W by their definition (`persist.Defined`); `ca remove --force`
- [x] 5. README (window, approvals, statement, commands, security), AGENTS.md rules: the
       window is the CA's policy; nothing returns before the close; persist removes by
       shape and Name
- [x] 6. `go test -count=1 ./...`; kira adapted to the API (its working tree,
       uncommitted), its unit and swtpm suites run; `../pin assh`
- [ ] 7. VM runs (`tools/vmtest.py --target both`, safearch's `tests/vm.sh`): later

## What breaks

- **Every CA is made again** (format and policy): kira's `KIRAasshCA`, safearch's
  `SAFEasshCA`; clients need the new `@cert-authority` line.
- `ASSH_CA_WINDOW` and `ca create --window` go; `ASSH_WINDOW_HANDLE`,
  `ASSH_CHILD_UIDS`, `assh close`, `ca sign` come.
- kira: `CAOptions.Window`, `CA.Window`, `hostkey.Close` change (above).
- The unprivileged half runs as a uid from the range, not nobody.

Found while implementing: W is closed when the CA is made, since before the
CA exists there is no W to close: a CA signs from the boot after its
creation. safearch's `--authority-once` in the initrd then certifies from
its second boot on (open question 1).

## Decisions (2026-10-29)

1. W's default handle `0x01802915`.
2. The child's uid range `0x7FFE0000-0x7FFEFFFF`.
3. `ca approve` asks to confirm on a terminal; `--yes` for scripts.
4. `ca remove --force` for leftovers at aSSH's handles, shown and confirmed.

## Open questions

1. safearch's first boot after `ca create --authority-once` in the initrd serves a
   temporary key: acceptable, or an explicit opt-in that leaves the window of the
   creating boot open (only where nothing runs before the agent closes it)?
