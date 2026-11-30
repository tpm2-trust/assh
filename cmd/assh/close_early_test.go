package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tpm2-trust/assh/internal/swtpmtest"
)

// Every way out of 'serve' and 'agent' closes the CA, also the ones before
// the TPM is open: a flag, assh.conf, the keys that may log in, the user
// (Strix, assh run 46507066832, vuln-0001).
func TestClosedOnEarlyFailure(t *testing.T) {
	sw := swtpmtest.Start(t)
	dir := t.TempDir()
	key, pub := authorityFiles(t, dir)
	ca, runDir := filepath.Join(dir, "ca.json"), filepath.Join(dir, "run")
	conf := filepath.Join(dir, "assh.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf("ASSH_TPM=%s\nASSH_CA=%s\nASSH_CA_SLOT_0=7\nASSH_AUTHORITY=%s\nASSH_AGENT_DIR=%s\nASSH_AGENT_UID=%d\n",
		sw.Sock, ca, pub, runDir, os.Getuid())), 0o644)
	run(t, "ca", "create", "--config", conf)
	run(t, "ca", "approve", "--yes", "--config", conf, "--authority-key", key)
	open := func() bool {
		t.Helper()
		return strings.Contains(run(t, "ca", "show", "--config", conf), "the CA is open: it signs")
	}

	clientPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(clientPub)
	keys, empty := filepath.Join(dir, "keys"), filepath.Join(dir, "empty")
	os.WriteFile(keys, ssh.MarshalAuthorizedKey(sshPub), 0o644)
	os.WriteFile(empty, nil, 0o644)
	broken := filepath.Join(dir, "broken.conf")
	os.WriteFile(broken, []byte("ASSH_NOPE=1\n"), 0o644)

	for _, c := range []struct {
		name string
		args []string
		ok   bool // exits 0
	}{
		{"serve: no authorized_keys", []string{"serve", "--config", conf, "--authorized-keys", filepath.Join(dir, "none"), "--", "/bin/true"}, false},
		{"serve: an empty authorized_keys", []string{"serve", "--config", conf, "--authorized-keys", empty, "--", "/bin/true"}, false},
		{"serve: an unknown flag", []string{"serve", "--config", conf, "--bogus-flag"}, false},
		{"serve: an unknown user", []string{"serve", "--config", conf, "--authorized-keys", keys, "--user", "assh-no-such-user", "--", "/bin/true"}, false},
		{"serve: neither a command nor a socket", []string{"serve", "--config", conf, "--authorized-keys", keys}, false},
		{"serve: an assh.conf that does not parse", []string{"serve", "--tpm", sw.Sock, "--config", broken}, false},
		{"serve: -h", []string{"serve", "--config", conf, "-h"}, true},
		{"agent: an unknown flag", []string{"agent", "--config", conf, "--bogus-flag"}, false},
		{"agent: -h", []string{"agent", "--config", conf, "-h"}, true},
	} {
		sw.Reboot(t)
		if !open() {
			t.Fatalf("%s: the CA is not open after the reboot", c.name)
		}
		out, err := assh(c.args...).CombinedOutput()
		if (err == nil) != c.ok || !strings.Contains(string(out), "PCR 15 extended") {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
		if open() {
			t.Errorf("%s: the CA is left open", c.name)
		}
	}
}

func TestTPMPathOf(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "assh.conf")
	os.WriteFile(conf, []byte("ASSH_TPM=/dev/from-conf\n"), 0o644)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--tpm", "/dev/a"}, "/dev/a"},
		{[]string{"-tpm=/dev/b", "--config", conf}, "/dev/b"},
		{[]string{"--config", conf}, "/dev/from-conf"},
		{[]string{"--config=" + conf, "--", "--tpm", "/dev/not-ours"}, "/dev/from-conf"},
		{[]string{"--config", filepath.Join(t.TempDir(), "none")}, "/dev/tpmrm0"},
	} {
		if got := tpmPathOf(c.args); got != c.want {
			t.Errorf("%q: %s, want %s", c.args, got, c.want)
		}
	}
}
