// Copyright (C) 2026 Benjamin Albreht
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package filter inspects untagged IMAP responses (LIST, LSUB, STATUS) and
// returns nil for those whose mailbox is hidden under the per-connection
// rules. All other lines are returned unchanged.
//
// Mailbox names are decoded from modified UTF-7 to UTF-8 before matching, so
// configuration rules can be written in plain UTF-8.
package filter

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/benalbrecht/imap-shadow/internal/rules"
	"github.com/emersion/go-imap/utf7"
)

// Filter applies a single Matcher to incoming server lines.
type Filter struct {
	user  string
	m     *rules.Matcher
	debug bool
}

// New wraps a rules Matcher in a Filter.
func New(user string, m *rules.Matcher) *Filter {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("IMAP_SHADOW_DEBUG_FILTER")))
	debug := v == "1" || v == "true" || v == "yes" || v == "on"
	return &Filter{user: user, m: m, debug: debug}
}

// ProcessResponse returns line for keep, or nil for drop.
// This handles server responses (LIST, LSUB, STATUS).
func (f *Filter) ProcessResponse(line []byte) []byte {
	if f == nil || f.m == nil || len(line) == 0 {
		return line
	}
	name, ok := mailboxFromResponse(line)
	if !ok {
		return line
	}
	decoded, err := utf7.Encoding.NewDecoder().String(name)
	if err != nil {
		decoded = name
	}
	hide, reason := f.m.HideDecision(decoded)
	if f.debug {
		log.Printf("filter: user=%q mailbox=%q hidden=%t reason=%s", f.user, decoded, hide, reason)
	}
	if hide {
		return nil
	}
	return line
}

// CheckCommand checks if a client command should be blocked.
// Returns a synthetic NO response if blocked, empty string if allowed.
func (f *Filter) CheckCommand(line []byte) string {
	if f == nil || f.m == nil || len(line) == 0 {
		return ""
	}

	cmd, folder, ok := parseCommand(line)
	if !ok {
		return ""
	}

	// For RENAME, check both source and destination (separated by \x00)
	if cmd == "RENAME" && len(folder) > 0 {
		parts := strings.SplitN(folder, "\x00", 2)
		for _, part := range parts {
			if part == "" {
				continue
			}
			decoded, err := utf7.Encoding.NewDecoder().String(part)
			if err != nil {
				decoded = part
			}
			hide, _ := f.m.HideDecision(decoded)
			if f.debug {
				log.Printf("filter: user=%q command=%q mailbox=%q hidden=%t", f.user, cmd, decoded, hide)
			}
			if hide {
				tag := extractTag(line)
				return fmt.Sprintf("%s NO [MAILBOXUNAVAILABLE] Access denied to hidden mailbox\r\n", tag)
			}
		}
		return ""
	}

	decoded, err := utf7.Encoding.NewDecoder().String(folder)
	if err != nil {
		decoded = folder
	}

	hide, _ := f.m.HideDecision(decoded)
	if f.debug {
		log.Printf("filter: user=%q command=%q mailbox=%q hidden=%t", f.user, cmd, decoded, hide)
	}

	if hide {
		tag := extractTag(line)
		return fmt.Sprintf("%s NO [MAILBOXUNAVAILABLE] Access denied to hidden mailbox\r\n", tag)
	}
	return ""
}

// extractTag extracts the command tag from the beginning of a line.
func extractTag(line []byte) string {
	line = bytes.TrimSpace(line)
	for i, b := range line {
		if b == ' ' || b == '\t' {
			return string(line[:i])
		}
	}
	return "*"
}

// parseCommand extracts the command name and mailbox/folder argument from a client command.
// Returns (command, folder, ok). Handles SELECT, EXAMINE, CREATE, DELETE, RENAME,
// APPEND, COPY, MOVE, SUBSCRIBE, UNSUBSCRIBE.
func parseCommand(line []byte) (cmd, folder string, ok bool) {
	line = bytes.TrimSpace(line)
	
	// Find tag (first space-delimited token)
	tagEnd := bytes.IndexByte(line, ' ')
	if tagEnd < 0 {
		return "", "", false
	}
	
	rest := line[tagEnd+1:]
	rest = bytes.TrimLeft(rest, " \t")
	
	// Find command (second token)
	cmdEnd := bytes.IndexByte(rest, ' ')
	if cmdEnd < 0 {
		return "", "", false
	}
	
	cmd = strings.ToUpper(string(rest[:cmdEnd]))
	args := rest[cmdEnd+1:]
	
	// Commands that take a single mailbox argument
	singleArgCmds := map[string]bool{
		"SELECT":      true,
		"EXAMINE":     true,
		"CREATE":      true,
		"DELETE":      true,
		"SUBSCRIBE":   true,
		"UNSUBSCRIBE": true,
	}
	
	if singleArgCmds[cmd] {
		folder, ok = extractMailbox(args)
		return cmd, folder, ok
	}
	
	// RENAME takes two mailbox arguments: old new
	// Block if EITHER source or destination is hidden
	if cmd == "RENAME" {
		oldMb, ok := extractMailbox(args)
		if !ok {
			return cmd, "", false
		}
		// Find where second argument starts
		// Skip first mailbox (already parsed)
		secondStart := skipMailbox(args)
		if secondStart >= len(args) {
			return cmd, oldMb, true // Only have old, will check that one
		}
		newMb, ok := extractMailbox(args[secondStart:])
		if !ok {
			return cmd, oldMb, true
		}
		// Return both mailboxes separated by special marker
		// Caller needs to check both
		return cmd, oldMb + "\x00" + newMb, true
	}
	
	// APPEND takes mailbox as first argument
	if cmd == "APPEND" {
		folder, ok = extractMailbox(args)
		return cmd, folder, ok
	}
	
	// COPY and MOVE take source set, then destination mailbox
	if cmd == "COPY" || cmd == "MOVE" || (cmd == "UID" && hasSubcommand(args, "COPY")) || (cmd == "UID" && hasSubcommand(args, "MOVE")) {
		// For COPY/MOVE, we care about the destination
		var destArgs []byte
		if cmd == "UID" {
			// Skip the subcommand (COPY/MOVE)
			fields := bytes.Fields(args)
			if len(fields) < 2 {
				return cmd, "", false
			}
			// Find where destination starts (after sequence set)
			destArgs = args[len(fields[0])+len(fields[1]):]
		} else {
			// First arg is sequence set, second is destination
			fields := bytes.Fields(args)
			if len(fields) < 2 {
				return cmd, "", false
			}
			// Rough approximation: skip first field (sequence set)
			idx := bytes.Index(args, []byte(" "))
			if idx < 0 {
				return cmd, "", false
			}
			destArgs = args[idx+1:]
		}
		folder, ok = extractMailbox(destArgs)
		return cmd, folder, ok
	}
	
	return "", "", false
}

// hasSubcommand checks if args start with a specific UID subcommand
func hasSubcommand(args []byte, subcmd string) bool {
	fields := bytes.Fields(args)
	if len(fields) == 0 {
		return false
	}
	return strings.EqualFold(string(fields[0]), subcmd)
}

// extractMailbox parses a mailbox name from command arguments.
// Handles quoted strings and atoms.
func extractMailbox(args []byte) (string, bool) {
	args = bytes.TrimLeft(args, " \t")
	if len(args) == 0 {
		return "", false
	}
	
	if args[0] == '"' {
		// Quoted string
		args = args[1:]
		var out []byte
		for i := 0; i < len(args); i++ {
			if args[i] == '\\' && i+1 < len(args) {
				out = append(out, args[i+1])
				i++
				continue
			}
			if args[i] == '"' {
				return string(out), true
			}
			out = append(out, args[i])
		}
		return "", false
	}
	
	// Atom - read until space or end
	for i, b := range args {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			return string(args[:i]), true
		}
	}
	return string(args), true
}

// skipMailbox advances past one mailbox argument in the args buffer.
// Returns the index where the next argument starts.
func skipMailbox(args []byte) int {
	args = bytes.TrimLeft(args, " \t")
	if len(args) == 0 {
		return len(args)
	}
	
	if args[0] == '"' {
		// Quoted string - find closing quote
		i := 1
		for i < len(args) {
			if args[i] == '\\' && i+1 < len(args) {
				i += 2
				continue
			}
			if args[i] == '"' {
				return i + 1
			}
			i++
		}
		return len(args)
	}
	
	// Literal - skip {N}\r\n<N bytes>
	if args[0] == '{' {
		end := bytes.IndexByte(args, '}')
		if end < 0 {
			return len(args)
		}
		digits := args[1:end]
		if len(digits) > 0 && digits[len(digits)-1] == '+' {
			digits = digits[:len(digits)-1]
		}
		n, err := strconv.Atoi(string(digits))
		if err != nil || n < 0 {
			return len(args)
		}
		// after '}', expect "\r\n"
		after := end + 1
		if after+2 > len(args) || args[after] != '\r' || args[after+1] != '\n' {
			return len(args)
		}
		start := after + 2
		if start+n > len(args) {
			return len(args)
		}
		return start + n
	}
	
	// Atom - read until space or end
	for i, b := range args {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			return i
		}
	}
	return len(args)
}

// mailboxFromResponse extracts the mailbox name from a "* LIST", "* LSUB" or
// "* STATUS" response. Returns ("", false) for any other line shape, or when
// parsing fails.
func mailboxFromResponse(line []byte) (string, bool) {
	if len(line) < 4 || line[0] != '*' || line[1] != ' ' {
		return "", false
	}
	rest := line[2:]
	upper := bytes.ToUpper(rest)
	switch {
	case bytes.HasPrefix(upper, []byte("LIST ")) || bytes.HasPrefix(upper, []byte("LSUB ")):
		return mailboxFromList(rest[5:])
	case bytes.HasPrefix(upper, []byte("STATUS ")):
		return mailboxFromStatus(rest[7:])
	}
	return "", false
}

// mailboxFromList parses the args of a LIST/LSUB response: "(flags) delim mailbox".
func mailboxFromList(b []byte) (string, bool) {
	p := &parser{buf: b}
	if !p.skipParenList() {
		return "", false
	}
	if !p.skipArg() { // delimiter
		return "", false
	}
	return p.readArg()
}

// mailboxFromStatus parses the args of a STATUS response: "mailbox (...)".
func mailboxFromStatus(b []byte) (string, bool) {
	p := &parser{buf: b}
	return p.readArg()
}

type parser struct {
	buf []byte
	pos int
}

func (p *parser) skipWS() {
	for p.pos < len(p.buf) && (p.buf[p.pos] == ' ' || p.buf[p.pos] == '\t') {
		p.pos++
	}
}

// skipParenList consumes a "(...)" list including nested parens.
func (p *parser) skipParenList() bool {
	p.skipWS()
	if p.pos >= len(p.buf) || p.buf[p.pos] != '(' {
		return false
	}
	depth := 0
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			p.pos++
			if depth == 0 {
				return true
			}
			continue
		}
		p.pos++
	}
	return false
}

// skipArg discards the next IMAP argument (atom, NIL, quoted, or literal).
func (p *parser) skipArg() bool {
	_, ok := p.readArg()
	return ok
}

// readArg reads a single IMAP argument and returns it as a Go string.
// For NIL, returns ("", true) — caller decides what NIL means.
func (p *parser) readArg() (string, bool) {
	p.skipWS()
	if p.pos >= len(p.buf) {
		return "", false
	}
	switch p.buf[p.pos] {
	case '"':
		return p.readQuoted()
	case '{':
		return p.readLiteral()
	default:
		return p.readAtom()
	}
}

func (p *parser) readQuoted() (string, bool) {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '"' {
		return "", false
	}
	p.pos++
	var out []byte
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		if c == '\\' && p.pos+1 < len(p.buf) {
			out = append(out, p.buf[p.pos+1])
			p.pos += 2
			continue
		}
		if c == '"' {
			p.pos++
			return string(out), true
		}
		out = append(out, c)
		p.pos++
	}
	return "", false
}

// readLiteral consumes a "{N}\r\n<N bytes>" form. The framer has already
// inlined the bytes for us.
func (p *parser) readLiteral() (string, bool) {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '{' {
		return "", false
	}
	end := bytes.IndexByte(p.buf[p.pos:], '}')
	if end < 0 {
		return "", false
	}
	digits := p.buf[p.pos+1 : p.pos+end]
	if len(digits) > 0 && digits[len(digits)-1] == '+' {
		digits = digits[:len(digits)-1]
	}
	n, err := strconv.Atoi(string(digits))
	if err != nil || n < 0 {
		return "", false
	}
	// after '}', expect "\r\n"
	after := p.pos + end + 1
	if after+2 > len(p.buf) || p.buf[after] != '\r' || p.buf[after+1] != '\n' {
		return "", false
	}
	start := after + 2
	if start+n > len(p.buf) {
		return "", false
	}
	val := string(p.buf[start : start+n])
	p.pos = start + n
	return val, true
}

func (p *parser) readAtom() (string, bool) {
	start := p.pos
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' || c == ')' {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", false
	}
	atom := string(p.buf[start:p.pos])
	if strings.EqualFold(atom, "NIL") {
		return "", true
	}
	return atom, true
}
