package server

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// clean is text from the unprivileged half made safe to log: it speaks SSH
// and is not trusted, and what it reports carries what a client sent (a
// login name, a channel's type). Every control character and every rune
// that does not print is escaped (\n, \x1b,  , a byte that is not
// UTF-8), so a client can neither forge a log line nor reach a terminal;
// the rest is kept as it is.
func clean(s string) string {
	if strings.IndexFunc(s, unprintable) < 0 && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unprintable(r):
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

func unprintable(r rune) bool { return !unicode.IsPrint(r) || r == utf8.RuneError }

// quoteName is a login name for a log line: as it is when it is plain text
// without spaces or quotes, else Go-quoted, so that no name reads as more
// of the line than it is.
func quoteName(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return unprintable(r) || unicode.IsSpace(r) || r == '"' || r == '\\'
	}) < 0 && utf8.ValidString(s) {
		return s
	}
	return strconv.QuoteToASCII(s)
}
