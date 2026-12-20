package tui

import (
	"bufio"
	"errors"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Run shows the TUI on the terminal until the user quits. It asks the
// terminal nothing and changes nothing outside the screen it draws.
func Run(opt Options) error {
	in, out := os.Stdin, os.Stdout
	if !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		return errors.New("tui needs a terminal; for scripts use the profile and source commands")
	}
	old, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	w.WriteString("\x1b[?1049h\x1b[?25l") // alternate screen, hide cursor
	defer func() {
		w.WriteString("\x1b[?25h\x1b[?1049l") // show cursor, back to the normal screen
		w.Flush()
		term.Restore(int(in.Fd()), old)
	}()

	m := New(opt)
	buf := make([]byte, 256)
	for {
		if _, h, err := term.GetSize(int(out.Fd())); err == nil {
			m.SetHeight(h)
		}
		w.WriteString("\x1b[H\x1b[2J")
		w.WriteString(strings.ReplaceAll(m.View(), "\n", "\r\n"))
		w.Flush()

		n, err := in.Read(buf)
		if err != nil {
			return err
		}
		for _, k := range parseKeys(buf[:n]) {
			if !m.Key(k) {
				return nil
			}
		}
	}
}

// parseKeys turns raw terminal input into key names (see Model.Key).
func parseKeys(b []byte) []string {
	seqs := map[string]string{
		"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left",
		"\x1bOA": "up", "\x1bOB": "down", "\x1bOC": "right", "\x1bOD": "left", "\x1b[Z": "shift+tab",
	}
	var keys []string
	for len(b) > 0 {
		if b[0] == 0x1b {
			if len(b) == 1 {
				return append(keys, "esc")
			}
			matched := false
			for seq, name := range seqs {
				if strings.HasPrefix(string(b), seq) {
					keys, b, matched = append(keys, name), b[len(seq):], true
					break
				}
			}
			if !matched { // unknown sequence: skip it
				i := 1
				for i < len(b) && (b[i] < 0x40 || b[i] > 0x7e || i == 1) {
					i++
				}
				b = b[min(i+1, len(b)):]
			}
			continue
		}
		switch c := b[0]; {
		case c == 3:
			keys = append(keys, "ctrl+c")
		case c == '\t':
			keys = append(keys, "tab")
		case c == '\r' || c == '\n':
			keys = append(keys, "enter")
		case c == 0x7f || c == 8:
			keys = append(keys, "backspace")
		case c == ' ':
			keys = append(keys, "space")
		case c < 0x20: // other control keys: ignore
		default:
			r, size := utf8.DecodeRune(b)
			keys = append(keys, string(r))
			b = b[size:]
			continue
		}
		b = b[1:]
	}
	return keys
}
