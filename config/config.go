// Package config is assh.conf: every setting of assh in one file, KEY=VALUE
// lines (ASSH_*), so that a command needs no more than --config. The CA
// (where it is kept, its key, its slots and their PCRs), the
// host key and the server. A flag given on the command line wins over the
// file. Projects that use assh as a library read the same file through this
// package and take the settings they use.
//
// Nothing in it is secret, and nothing in it is trusted: the CA's slots
// come from the CA file, which the TPM checks; the file only says what the
// CA should look like (Match).
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tpm2-trust/assh/hostkey"
	"github.com/tpm2-trust/assh/sandbox"
	"github.com/tpm2-trust/assh/server"
)

// DefaultPath is where the assh command looks when no --config is given.
const DefaultPath = "/etc/assh/assh.conf"

// Config is the file. A key the file leaves out has its default.
type Config struct {
	TPM string // ASSH_TPM

	CA         string        // ASSH_CA: the CA file, or efi:NAME
	CAType     hostkey.Type  // ASSH_CA_TYPE
	Bank       hostkey.Bank  // ASSH_CA_BANK
	Slots      map[int][]int // ASSH_CA_SLOT_<N>: each slot's PCRs
	Signed     map[int][]int // ASSH_CA_SLOT_<N>_SIGNED: PCRs of slot N that ASSH_PCR_KEY signs
	PCRKey     string        // ASSH_PCR_KEY: the public key (PEM) whose signatures of PCRs a slot takes
	PCRSigs    string        // ASSH_PCR_SIGNATURE: its signatures as systemd writes them (JSON)
	PolicyRef  string        // ASSH_CA_REF
	Authority  string        // ASSH_AUTHORITY: the authority's public key (PEM), a key elsewhere
	AuthTPM    bool          // ASSH_AUTHORITY_TPM: the authority in the TPM, opened by a PIN
	AuthOnce   bool          // ASSH_AUTHORITY_ONCE: an authority for the creation alone
	OpenEvents []string      // ASSH_CA_OPEN_EVENTS: with AuthOnce, open at what these events make PCR 15, left open in the creation's boot
	PINHandle  uint32        // ASSH_PIN_HANDLE
	CounterHdl uint32        // ASSH_COUNTER_HANDLE

	HostKeyType hostkey.Type // ASSH_HOSTKEY_TYPE
	Principals  []string     // ASSH_PRINCIPALS: comma-separated; * any
	KeyID       string       // ASSH_KEY_ID
	State       string       // ASSH_STATE: "" the command's own

	Listen         string // ASSH_LISTEN
	AuthorizedKeys string // ASSH_AUTHORIZED_KEYS
	User           string // ASSH_USER
	Socket         string // ASSH_SOCKET
	// ASSH_CHILD_UIDS: where the unprivileged half's uid is chosen from
	ChildUIDs sandbox.UIDRange
	// ASSH_MAX_STARTUPS (start:rate:full), ASSH_STARTUPS_PER_SOURCE,
	// ASSH_KEX_TIMEOUT, ASSH_LOGIN_TIMEOUT: what connections that have not
	// logged in yet get
	Limits server.Limits

	AgentDir string // ASSH_AGENT_DIR
	AgentUID int    // ASSH_AGENT_UID

	// Set are the keys the file sets, so that a program can refuse those
	// it has no use for.
	Set map[string]bool
}

// Default is a file without lines.
func Default() Config {
	return Config{
		TPM:         "/dev/tpmrm0",
		CAType:      hostkey.P256,
		Bank:        hostkey.SHA256,
		Slots:       map[int][]int{},
		Signed:      map[int][]int{},
		PolicyRef:   "assh",
		PINHandle:   uint32(hostkey.DefaultPINHandle),
		CounterHdl:  uint32(hostkey.DefaultCounterHandle),
		HostKeyType: hostkey.P256,
		Principals:  []string{"*"},
		KeyID:       "assh",
		Listen:      ":22",
		ChildUIDs:   sandbox.DefaultUIDs,
		Limits:      server.DefaultLimits(),
		AgentDir:    "/run/assh",
		Set:         map[string]bool{},
	}
}

// Load reads the file at path; an error os.IsNotExist knows when there is
// none.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Default(), err
	}
	c, err := Parse(data)
	if err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse reads the file's contents: the first line it refuses is the error.
func Parse(data []byte) (Config, error) {
	c := Default()
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return c, fmt.Errorf("line %d: expected KEY=VALUE", n)
		}
		key = strings.TrimSpace(key)
		val = unquote(strings.TrimSpace(val))
		if c.Set[key] {
			return c, fmt.Errorf("line %d: %s is set twice", n, key)
		}
		if err := c.set(key, val); err != nil {
			return c, fmt.Errorf("line %d: %s: %w", n, key, err)
		}
		c.Set[key] = true
	}
	if err := sc.Err(); err != nil {
		return c, err
	}
	return c, c.check()
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// slotKey is the key of slot n.
func slotKey(n int) string { return "ASSH_CA_SLOT_" + strconv.Itoa(n) }

func (c *Config) set(key, val string) error {
	var err error
	if s, ok := strings.CutPrefix(key, "ASSH_CA_SLOT_"); ok {
		s, signed := strings.CutSuffix(s, "_SIGNED")
		n, aerr := strconv.Atoi(s)
		if aerr != nil || n < 0 || n >= hostkey.MaxSlots || strconv.Itoa(n) != s {
			return fmt.Errorf("the slots are ASSH_CA_SLOT_0 to ASSH_CA_SLOT_%d", hostkey.MaxSlots-1)
		}
		p, perr := hostkey.ParsePCRs(val)
		if perr != nil {
			return perr
		}
		if signed {
			c.Signed[n] = p
		} else {
			c.Slots[n] = p
		}
		return nil
	}
	switch key {
	case "ASSH_TPM":
		c.TPM, err = nonEmpty(val)
	case "ASSH_CA":
		c.CA, err = nonEmpty(val)
	case "ASSH_CA_TYPE":
		c.CAType, err = hostkey.ParseType(val)
	case "ASSH_CA_BANK":
		c.Bank, err = hostkey.ParseBank(val)
	case "ASSH_CA_REF":
		if len(val) > 32 {
			return errors.New("at most 32 bytes")
		}
		c.PolicyRef = val
	case "ASSH_AUTHORITY":
		c.Authority, err = nonEmpty(val)
	case "ASSH_AUTHORITY_TPM":
		c.AuthTPM, err = yesNo(val)
	case "ASSH_AUTHORITY_ONCE":
		c.AuthOnce, err = yesNo(val)
	case "ASSH_PCR_KEY":
		c.PCRKey, err = nonEmpty(val)
	case "ASSH_PCR_SIGNATURE":
		c.PCRSigs, err = nonEmpty(val)
	case "ASSH_PIN_HANDLE":
		c.PINHandle, err = handle(val)
	case "ASSH_COUNTER_HANDLE":
		c.CounterHdl, err = handle(val)
	case "ASSH_HOSTKEY_TYPE":
		c.HostKeyType, err = hostkey.ParseType(val)
	case "ASSH_PRINCIPALS":
		c.Principals = SplitList(val)
		if len(c.Principals) == 0 {
			return errors.New("names the certificate is valid for, comma-separated, or *")
		}
	case "ASSH_KEY_ID":
		c.KeyID, err = nonEmpty(val)
	case "ASSH_CA_OPEN_EVENTS":
		c.OpenEvents = SplitList(val)
		if len(c.OpenEvents) == 0 {
			return errors.New("events measured into PCR 15 from zero, comma-separated")
		}
	case "ASSH_STATE":
		c.State = val
	case "ASSH_LISTEN":
		c.Listen, err = nonEmpty(val)
	case "ASSH_AUTHORIZED_KEYS":
		c.AuthorizedKeys, err = nonEmpty(val)
	case "ASSH_USER":
		c.User = val
	case "ASSH_SOCKET":
		c.Socket = val
	case "ASSH_CHILD_UIDS":
		c.ChildUIDs, err = sandbox.ParseUIDRange(val)
	case "ASSH_MAX_STARTUPS":
		c.Limits.Startups, err = server.ParseStartups(val)
	case "ASSH_STARTUPS_PER_SOURCE":
		c.Limits.PerSource, err = strconv.Atoi(val)
		if err == nil && c.Limits.PerSource < 1 {
			err = errors.New("at least 1")
		}
	case "ASSH_KEX_TIMEOUT":
		c.Limits.Exchange, err = positiveDuration(val)
	case "ASSH_LOGIN_TIMEOUT":
		c.Limits.Login, err = positiveDuration(val)
	case "ASSH_AGENT_DIR":
		c.AgentDir, err = nonEmpty(val)
	case "ASSH_AGENT_UID":
		c.AgentUID, err = strconv.Atoi(val)
		if err == nil && c.AgentUID < 0 {
			err = errors.New("a user id")
		}
	default:
		return errors.New("unknown key")
	}
	return err
}

// check is what one line cannot tell.
func (c *Config) check() error {
	if err := c.Limits.Check(); err != nil {
		return fmt.Errorf("ASSH_KEX_TIMEOUT, ASSH_LOGIN_TIMEOUT: %w", err)
	}
	if n := btoi(c.Authority != "") + btoi(c.AuthTPM) + btoi(c.AuthOnce); n > 1 {
		return errors.New("ASSH_AUTHORITY, ASSH_AUTHORITY_TPM=yes and ASSH_AUTHORITY_ONCE=yes: the authority is one of them")
	}
	if len(c.OpenEvents) > 0 && !c.AuthOnce {
		return errors.New("ASSH_CA_OPEN_EVENTS is for ASSH_AUTHORITY_ONCE=yes alone")
	}
	for n, p := range c.Signed {
		base, ok := c.Slots[n]
		if !ok {
			return fmt.Errorf("%s_SIGNED without %s", slotKey(n), slotKey(n))
		}
		if slices.ContainsFunc(p, func(x int) bool { return slices.Contains(base, x) }) {
			return fmt.Errorf("%s_SIGNED names a PCR %s reads: a PCR is approved or signed, not both", slotKey(n), slotKey(n))
		}
		if c.PCRKey == "" {
			return fmt.Errorf("%s_SIGNED without ASSH_PCR_KEY: whose signatures?", slotKey(n))
		}
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonEmpty(v string) (string, error) {
	if v == "" {
		return "", errors.New("empty")
	}
	return v, nil
}

func yesNo(v string) (bool, error) {
	switch v {
	case "yes":
		return true, nil
	case "no", "":
		return false, nil
	}
	return false, fmt.Errorf("yes or no, not %q", v)
}

func handle(v string) (uint32, error) {
	h, err := strconv.ParseUint(v, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("an NV handle, not %q", v)
	}
	return uint32(h), nil
}

// SplitList splits a comma-separated list, leaving out empty items.
func SplitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// SlotNumbers are the file's slots, in order.
func (c Config) SlotNumbers() []int {
	var out []int
	for n := range c.Slots {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// Lines are the file's lines for c: every key that differs from its
// default, and the CA and its slots always, in a fixed order.
func (c Config) Lines() [][2]string {
	d := Default()
	var out [][2]string
	add := func(key, val, def string, always bool) {
		if always || val != def {
			out = append(out, [2]string{key, val})
		}
	}
	add("ASSH_TPM", c.TPM, d.TPM, false)
	add("ASSH_CA", c.CA, "", true)
	add("ASSH_CA_TYPE", string(c.CAType), string(d.CAType), false)
	add("ASSH_CA_BANK", string(c.Bank), string(d.Bank), false)
	for _, n := range c.SlotNumbers() {
		add(slotKey(n), pcrs(c.Slots[n]), "", true)
		add(slotKey(n)+"_SIGNED", pcrs(c.Signed[n]), "", false)
	}
	add("ASSH_PCR_KEY", c.PCRKey, "", false)
	add("ASSH_PCR_SIGNATURE", c.PCRSigs, "", false)
	add("ASSH_CA_REF", c.PolicyRef, d.PolicyRef, false)
	add("ASSH_AUTHORITY", c.Authority, "", false)
	add("ASSH_AUTHORITY_TPM", map[bool]string{true: "yes", false: "no"}[c.AuthTPM], "no", false)
	add("ASSH_AUTHORITY_ONCE", map[bool]string{true: "yes", false: "no"}[c.AuthOnce], "no", false)
	add("ASSH_CA_OPEN_EVENTS", strings.Join(c.OpenEvents, ","), "", false)
	add("ASSH_PIN_HANDLE", fmt.Sprintf("0x%08X", c.PINHandle), fmt.Sprintf("0x%08X", d.PINHandle), false)
	add("ASSH_COUNTER_HANDLE", fmt.Sprintf("0x%08X", c.CounterHdl), fmt.Sprintf("0x%08X", d.CounterHdl), false)
	add("ASSH_HOSTKEY_TYPE", string(c.HostKeyType), string(d.HostKeyType), false)
	add("ASSH_PRINCIPALS", strings.Join(c.Principals, ","), "*", false)
	add("ASSH_KEY_ID", c.KeyID, d.KeyID, false)
	add("ASSH_STATE", c.State, "", false)
	add("ASSH_LISTEN", c.Listen, d.Listen, false)
	add("ASSH_AUTHORIZED_KEYS", c.AuthorizedKeys, "", false)
	add("ASSH_USER", c.User, "", false)
	add("ASSH_SOCKET", c.Socket, "", false)
	add("ASSH_CHILD_UIDS", c.ChildUIDs.String(), d.ChildUIDs.String(), false)
	add("ASSH_MAX_STARTUPS", c.Limits.Startups.String(), d.Limits.Startups.String(), false)
	add("ASSH_STARTUPS_PER_SOURCE", strconv.Itoa(c.Limits.PerSource), strconv.Itoa(d.Limits.PerSource), false)
	add("ASSH_KEX_TIMEOUT", c.Limits.Exchange.String(), d.Limits.Exchange.String(), false)
	add("ASSH_LOGIN_TIMEOUT", c.Limits.Login.String(), d.Limits.Login.String(), false)
	add("ASSH_AGENT_DIR", c.AgentDir, d.AgentDir, false)
	add("ASSH_AGENT_UID", strconv.Itoa(c.AgentUID), "0", false)
	return out
}

func pcrs(p []int) string { return hostkey.Numbers(p) }

// PCRs are the PCRs any slot reads (not the signed ones), in order.
func (c Config) PCRs() []int {
	var out []int
	for _, p := range c.Slots {
		out = append(out, p...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Format is the file for c alone, with header (comment lines) above the
// lines.
func Format(c Config, header string) []byte {
	var lines []string
	if header != "" {
		for _, l := range strings.Split(strings.TrimRight(header, "\n"), "\n") {
			lines = append(lines, strings.TrimRight("# "+l, " "))
		}
		lines = append(lines, "")
	}
	for _, kv := range c.Lines() {
		lines = append(lines, kv[0]+"="+quote(kv[1]))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// Write writes c to path and keeps the rest of the file: a line of a key
// c sets is replaced, one of a key it no longer sets (a slot taken away, a
// default) is dropped, the others are added at the end; comments stay. A
// missing file is created with header above the lines.
func Write(path string, c Config, header string) error {
	if err := c.check(); err != nil {
		return err
	}
	want := map[string]string{}
	var order []string
	for _, kv := range c.Lines() {
		want[kv[0]] = quote(kv[1])
		order = append(order, kv[0])
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(data) == 0 {
		return os.WriteFile(path, Format(c, header), 0o644)
	}
	var lines []string
	done := map[string]bool{}
	for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		key, _, ok := strings.Cut(strings.TrimSpace(l), "=")
		key = strings.TrimSpace(key)
		if !ok || strings.HasPrefix(key, "#") || !strings.HasPrefix(key, "ASSH_") {
			lines = append(lines, l)
			continue
		}
		if v, ok := want[key]; ok && !done[key] {
			lines = append(lines, key+"="+v)
			done[key] = true
		}
	}
	for _, k := range order {
		if !done[k] {
			lines = append(lines, k+"="+want[k])
		}
	}
	out := []byte(strings.Join(lines, "\n") + "\n")
	if bytes.Equal(out, data) {
		return nil
	}
	return os.WriteFile(path, out, 0o644)
}

func quote(v string) string {
	if strings.ContainsAny(v, " \t#\"'") {
		return `"` + v + `"`
	}
	return v
}

// Match makes the CA's slots the file's: a slot the file adds is added, one
// it leaves out is taken away with its approvals, one whose PCRs changed is
// replaced (its approvals go). The file's key type, bank and
// policy ref are the CA's for good: a difference is an error that says to create
// the CA again. changed says whether the CA is different now; a file
// without slots changes nothing.
func (c Config) Match(ca *hostkey.CA) (changed bool, err error) {
	switch {
	case !slices.Contains(c.CAType.Choices(), ca.Type):
		return false, fmt.Errorf("ASSH_CA_TYPE is %s, the CA's key %s: create the CA again", c.CAType, ca.Type)
	case c.Bank != hostkey.Auto && c.Bank != ca.Bank:
		return false, fmt.Errorf("ASSH_CA_BANK is %s, the CA's bank %s: create the CA again", c.Bank, ca.Bank)
	case c.PolicyRef != ca.Use:
		return false, fmt.Errorf("ASSH_CA_REF is %q, the CA's use %q: create the CA again", c.PolicyRef, ca.Use)
	}
	if len(c.Slots) == 0 {
		return false, nil
	}
	// Signed PCRs and their key are in a slot's approvals: the file names
	// them as the CA has them, or the CA is made again.
	for _, s := range ca.Slots {
		if _, ok := c.Slots[s.Number]; !ok {
			continue
		}
		var have []int
		if s.Signed != nil {
			have = s.Signed.PCRs
		}
		if !slices.Equal(have, c.Signed[s.Number]) {
			return false, fmt.Errorf("%s_SIGNED is %q, the CA's slot %d signs %q: create the CA again", slotKey(s.Number), pcrs(c.Signed[s.Number]), s.Number, pcrs(have))
		}
	}
	for n := range c.Signed {
		if ca.Slot(n) == nil {
			return false, fmt.Errorf("%s_SIGNED for a slot the CA does not have: create the CA again", slotKey(n))
		}
	}
	old, oldApprovals := ca.Slots, ca.Approvals
	ca.Slots = nil
	for _, n := range c.SlotNumbers() {
		if err := ca.AddSlot(n, c.Slots[n]); err != nil {
			ca.Slots = old
			return false, err
		}
		if i := slices.IndexFunc(old, func(s hostkey.Slot) bool { return s.Number == n }); i >= 0 {
			ca.Slot(n).Signed = old[i].Signed
		}
	}
	ca.Approvals = slices.DeleteFunc(slices.Clone(oldApprovals), func(a hostkey.Approval) bool {
		i := slices.IndexFunc(old, func(s hostkey.Slot) bool { return s.Number == a.Slot })
		n := ca.Slot(a.Slot)
		return i < 0 || n == nil || !slices.Equal(old[i].PCRs, n.PCRs)
	})
	return !slices.EqualFunc(old, ca.Slots, func(a, b hostkey.Slot) bool {
		return a.Number == b.Number && slices.Equal(a.PCRs, b.PCRs)
	}), nil
}

// positiveDuration is a Go duration above zero (10s, 1m30s).
func positiveDuration(val string) (time.Duration, error) {
	d, err := time.ParseDuration(val)
	if err == nil && d <= 0 {
		err = errors.New("above zero")
	}
	return d, err
}
