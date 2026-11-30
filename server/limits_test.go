package server

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseStartups(t *testing.T) {
	for in, want := range map[string]Startups{"4:30:8": {4, 30, 8}, "10": {10, 100, 10}, " 2 : 50 : 3 ": {2, 50, 3}} {
		if got, err := ParseStartups(in); err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a", "4:30", "0", "5:30:4", "4:0:8", "4:101:8", "1:2:3:4"} {
		if _, err := ParseStartups(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if s := (Startups{4, 30, 8}).String(); s != "4:30:8" {
		t.Error(s)
	}
	if err := (Limits{Exchange: time.Minute}).Check(); err == nil {
		t.Error("a key exchange longer than the login accepted")
	}
}

func TestSource(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.1:22":           "192.0.2.1",
		"[::ffff:192.0.2.1]:22":  "192.0.2.1",
		"[2001:db8:1:2:3::4]:22": "2001:db8:1:2::/64",
		"[2001:db8:1:2:ff::]:22": "2001:db8:1:2::/64",
	} {
		a, _ := net.ResolveTCPAddr("tcp", addr)
		if got := source(a); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

// The gate: so many per source, none past full, from start on a rising
// share dropped.
func TestGate(t *testing.T) {
	g := newGate(Limits{Startups: Startups{2, 30, 4}, PerSource: 2})
	var asked []int
	g.drop = func(p int) bool { asked = append(asked, p); return false }
	from := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1} }
	var rel []func()
	for _, ip := range []string{"10.0.0.1", "10.0.0.1"} {
		r, ok := g.admit(from(ip))
		if !ok {
			t.Fatal("refused below the limits")
		}
		rel = append(rel, r)
	}
	if _, ok := g.admit(from("10.0.0.1")); ok {
		t.Fatal("a third from one source admitted")
	}
	r3, ok3 := g.admit(from("10.0.0.2"))
	r4, ok4 := g.admit(from("10.0.0.3"))
	if !ok3 || !ok4 {
		t.Fatal("other sources refused")
	}
	if len(asked) != 2 || asked[0] != 30 || asked[1] != 65 {
		t.Fatalf("drop asked with %v, want [30 65]", asked)
	}
	if _, ok := g.admit(from("10.0.0.4")); ok {
		t.Fatal("admitted past full")
	}
	rel[0]()
	rel[0]() // twice is once
	if g.n != 3 || g.per["10.0.0.1"] != 1 {
		t.Fatalf("after a release: %d, %v", g.n, g.per)
	}
	r3()
	r4()
	rel[1]()
	if g.n != 0 || len(g.per) != 0 {
		t.Fatalf("all released: %d, %v", g.n, g.per)
	}
}

// closed says whether c is closed by the server (EOF) before the deadline.
func closed(c net.Conn, within time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(within))
	_, err := io.ReadAll(c)
	return err == nil // EOF, not the deadline
}

// One host's idle connections do not keep another out (TODO-SEC P2-7).
func TestOneSourceCannotLockOut(t *testing.T) {
	ts := startLimits(t, nil, Limits{})
	addr := "127.0.0.1:" + strconv.Itoa(ts.port)
	var idle []net.Conn
	for range 8 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		idle = append(idle, c)
	}
	// Two are kept: read the version line; the others are closed.
	kept := 0
	for _, c := range idle {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4)
		if n, _ := io.ReadFull(c, buf); n == 4 {
			kept++
		}
	}
	if kept != 2 {
		t.Fatalf("%d idle connections from one source kept, want 2", kept)
	}
	// Another source logs in.
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: 10 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(ts.client)},
		HostKeyCallback: ssh.FixedHostKey(ts.hostKey), Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("another source locked out: %v", err)
	}
	ssh.NewClient(cc, chans, reqs).Close()
}

// A connection that never finishes the key exchange gets Exchange, not
// Login.
func TestKeyExchangeTime(t *testing.T) {
	ts := startLimits(t, nil, Limits{Exchange: 300 * time.Millisecond, Login: time.Minute})
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(ts.port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !closed(c, 20*time.Second) {
		t.Fatal("an idle connection is still open well past the key exchange's time")
	}
	// A login that finishes the exchange is not cut at Exchange.
	cl, err := ts.dial(t, ts.client)
	if err != nil {
		t.Fatalf("a login: %v", err)
	}
	cl.Close()
}
