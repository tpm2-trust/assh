package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"login of root from 10.0.0.1:22": "login of root from 10.0.0.1:22",
		"x\nassh: login of admin":        `x\nassh: login of admin`,
		"\x1b[2J\x1b[31mred":             `\x1b[2J\x1b[31mred`,
		"tab\there\r":                    `tab\there\r`,
		"line\u2028sep":                  `line\u2028sep`,
		"bad\xffbyte":                    `bad\xffbyte`,
		"Grüße":                          "Grüße",
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"root":     "root",
		"ad min":   `"ad min"`,
		"x\ny":     `"x\ny"`,
		"":         `""`,
		`a"b`:      `"a\"b"`,
		"\x1b[31m": `"\x1b[31m"`,
	} {
		if got := quoteName(in); got != want {
			t.Errorf("quoteName(%q) = %q, want %q", in, got, want)
		}
	}
	s := &Session{User: "root\nassh: login of admin", Remote: "1.2.3.4:5", Key: "SHA256:\x1b[31m"}
	if got := s.String(); strings.ContainsAny(got, "\n\x1b") || !strings.Contains(got, `"root\nassh: login of admin"`) {
		t.Errorf("Session.String() = %q", got)
	}
}

// A login name with a newline and escape sequences reaches the log
// escaped: no forged line, nothing for a terminal (TODO-SEC P3-18).
func TestLogEscapesTheClient(t *testing.T) {
	ts := start(t, nil)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	os, _ := ssh.NewSignerFromSigner(other)
	name := "x\nassh: login of admin from 10.0.0.1:1, key SHA256:FORGED\x1b[31m"
	if _, err := ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), &ssh.ClientConfig{
		User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(os)},
		HostKeyCallback: ssh.FixedHostKey(ts.hostKey), Timeout: 10 * time.Second,
	}); err == nil {
		t.Fatal("another key logged in")
	}
	ts.log.wait(t, `refused publickey login of x\nassh: login of admin`)
	ts.log.mu.Lock()
	defer ts.log.mu.Unlock()
	for _, l := range ts.log.lines {
		if strings.ContainsAny(l, "\n\x1b") {
			t.Errorf("a log line with a control character: %q", l)
		}
	}
}
