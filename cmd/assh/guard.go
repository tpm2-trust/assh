package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"
	"sync"

	"github.com/google/go-tpm/tpm2/transport"

	"github.com/tpm2-trust/assh/hostkey"
)

// caGuard closes the CA on every way out of 'serve' and 'agent', from
// their first line on: a flag or assh.conf that does not parse, keys that
// cannot be read, a signal - not only a failure once the TPM is open
// (issue). It closes through the TPM at --tpm, else at assh.conf's, else
// at the default, as 'close' does.
//
//	g := guardCA(args)
//	defer g.finish(&err)
//	... fs.Parse; g.setPath(h.tpm) ...
//	hk, err := h.issue(g, logger)
type caGuard struct {
	mu     sync.Mutex
	path   string
	signal *hostkey.SignalClose
	closed bool // issue's own close has run
}

func guardCA(args []string) *caGuard {
	g := &caGuard{path: tpmPathOf(args)}
	g.signal = hostkey.CloseOnSignal(g.open, logger)
	return g
}

// setPath is the TPM's path as the flags give it, once they are parsed.
func (g *caGuard) setPath(path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.path = path
}

func (g *caGuard) tpmPath() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.path
}

func (g *caGuard) open() (transport.TPMCloser, error) { return openTPM(g.tpmPath())() }

// issued is issue's: its own close has run.
func (g *caGuard) issued() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.signal.Stop()
}

// finish closes the CA unless issue has, and adds what failed to *err.
func (g *caGuard) finish(err *error) {
	defer g.signal.Stop()
	g.mu.Lock()
	closed := g.closed
	g.mu.Unlock()
	if closed {
		return
	}
	path := g.tpmPath()
	tpm, terr := waitTPM(path, g.open, logger)
	if terr != nil {
		*err = errors.Join(*err, fmt.Errorf("THE CA IS NOT CLOSED: %w", terr))
		return
	}
	t := g.signal.TPM(tpm)
	defer t.Close()
	if cerr := closeCA(t, logger); cerr != nil {
		*err = errors.Join(*err, fmt.Errorf("THE CA IS NOT CLOSED: %w", cerr))
	}
}

// tpmPathOf is the TPM's path for args before they are parsed: --tpm,
// else assh.conf's (a file that does not parse gives the default), else
// the default. The flags given after a command's "--" are not assh's.
func tpmPathOf(args []string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "tpm" {
			continue
		}
		if !hasVal {
			if i+1 >= len(args) {
				break
			}
			val = args[i+1]
		}
		return val
	}
	cfg, _ := commandConfig(flag.NewFlagSet("", flag.ContinueOnError), args)
	return cfg.TPM
}
