package server

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits are what the unprivileged half allows the connections that have
// not logged in yet, so that one host cannot keep everyone else out.
// A zero field is its default (DefaultLimits).
type Limits struct {
	// Startups is OpenSSH's MaxStartups: from Start unfinished logins on, a
	// new connection is dropped with Rate percent, rising to 100 at Full.
	Startups Startups
	// PerSource is how many unfinished logins one source may have: an
	// IPv4 address, an IPv6 /64.
	PerSource int
	// Exchange is the time for the version and the key exchange, Login the
	// time from the connection to the login.
	Exchange, Login time.Duration
}

// Startups is start:rate:full (OpenSSH's MaxStartups).
type Startups struct{ Start, Rate, Full int }

// DefaultLimits: MaxStartups 4:30:8, 2 per source, 10 s for the key
// exchange, 30 s for the login.
func DefaultLimits() Limits {
	return Limits{Startups: Startups{4, 30, 8}, PerSource: 2, Exchange: 10 * time.Second, Login: 30 * time.Second}
}

// ParseStartups reads start:rate:full, or a single number: full, dropping
// nothing before it.
func ParseStartups(s string) (Startups, error) {
	parts := strings.Split(s, ":")
	var n []int
	for _, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return Startups{}, fmt.Errorf("start:rate:full or a number, not %q", s)
		}
		n = append(n, v)
	}
	var st Startups
	switch len(n) {
	case 1:
		st = Startups{n[0], 100, n[0]}
	case 3:
		st = Startups{n[0], n[1], n[2]}
	default:
		return Startups{}, fmt.Errorf("start:rate:full or a number, not %q", s)
	}
	return st, st.check()
}

func (s Startups) check() error {
	if s.Full < 1 || s.Start < 1 || s.Start > s.Full || s.Rate < 1 || s.Rate > 100 {
		return fmt.Errorf("start:rate:full needs 1 <= start <= full and a rate of 1 to 100, not %s", s)
	}
	return nil
}

func (s Startups) String() string {
	if s.Start == s.Full && s.Rate == 100 {
		return strconv.Itoa(s.Full)
	}
	return fmt.Sprintf("%d:%d:%d", s.Start, s.Rate, s.Full)
}

// withDefaults is l with each zero field its default.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.Startups == (Startups{}) {
		l.Startups = d.Startups
	}
	if l.PerSource == 0 {
		l.PerSource = d.PerSource
	}
	if l.Exchange == 0 {
		l.Exchange = d.Exchange
	}
	if l.Login == 0 {
		l.Login = d.Login
	}
	return l
}

// Check says whether l, its defaults filled in, can be served.
func (l Limits) Check() error {
	l = l.withDefaults()
	if err := l.Startups.check(); err != nil {
		return err
	}
	if l.PerSource < 1 {
		return errors.New("at least 1 unfinished login per source")
	}
	if l.Exchange <= 0 || l.Login < l.Exchange {
		return fmt.Errorf("the key exchange's time (%s) is above zero and at most the login's (%s)", l.Exchange, l.Login)
	}
	return nil
}

// gate counts the unfinished logins, all and per source.
type gate struct {
	lim  Limits
	drop func(percent int) bool

	mu  sync.Mutex
	n   int
	per map[string]int
}

func newGate(l Limits) *gate {
	return &gate{lim: l.withDefaults(), per: map[string]int{},
		drop: func(p int) bool { return rand.IntN(100) < p }}
}

// admit takes a place for a connection from addr, or says no; release
// gives it back.
func (g *gate) admit(addr net.Addr) (release func(), ok bool) {
	src := source(addr)
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.lim.Startups
	if g.n >= st.Full || g.per[src] >= g.lim.PerSource {
		return nil, false
	}
	if g.n >= st.Start {
		p := st.Rate
		if st.Full > st.Start {
			p += (100 - st.Rate) * (g.n - st.Start) / (st.Full - st.Start)
		}
		if g.drop(p) {
			return nil, false
		}
	}
	g.n++
	g.per[src]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.n--
			if g.per[src]--; g.per[src] <= 0 {
				delete(g.per, src)
			}
		})
	}, true
}

// source is what counts as one source: an IPv4 address, an IPv6 /64.
func source(addr net.Addr) string {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return addr.String()
	}
	if v4 := tcp.IP.To4(); v4 != nil {
		return v4.String()
	}
	return tcp.IP.Mask(net.CIDRMask(64, 128)).String() + "/64"
}
