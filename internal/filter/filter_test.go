// Copyright (C) 2026 Benjamin Albreht
// SPDX-License-Identifier: AGPL-3.0-or-later

package filter

import (
	"strings"
	"testing"

	"github.com/benalbrecht/imap-shadow/internal/rules"
)

func mkFilter(hide ...string) *Filter {
	r := &rules.Rules{
		Users: []rules.UserRule{{User: "*", Hide: hide}},
	}
	return New("alice", r.For("alice"))
}

func TestPassthroughNonResponseLines(t *testing.T) {
	f := mkFilter("Trash")
	for _, line := range []string{
		"a1 OK NOOP completed\r\n",
		"+ go ahead\r\n",
		"* 1 EXISTS\r\n",
		"* OK [CAPABILITY IMAP4rev1] hi\r\n",
		"",
	} {
		if got := f.ProcessResponse([]byte(line)); string(got) != line {
			t.Errorf("%q: got %q", line, got)
		}
	}
}

func TestListQuotedMailboxHidden(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte(`* LIST (\HasNoChildren) "/" "Trash"` + "\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop, got %q", got)
	}
}

func TestListQuotedMailboxKept(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte(`* LIST (\HasNoChildren) "/" "Inbox"` + "\r\n")
	if got := f.ProcessResponse(in); string(got) != string(in) {
		t.Errorf("expected keep, got %q", got)
	}
}

func TestListLiteralMailboxHidden(t *testing.T) {
	f := mkFilter("Trash!")
	in := []byte("* LIST (\\HasNoChildren) \"/\" {6}\r\nTrash!\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop, got %q", got)
	}
}

func TestListAtomMailboxHidden(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte("* LIST () \"/\" Trash\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop, got %q", got)
	}
}

func TestListNilDelimiter(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte("* LIST () NIL \"Trash\"\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop with NIL delim, got %q", got)
	}
}

func TestLsubHidden(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte("* LSUB () \"/\" \"Trash\"\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop, got %q", got)
	}
}

func TestStatusMailboxHidden(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte(`* STATUS "Trash" (MESSAGES 5 RECENT 0)` + "\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop, got %q", got)
	}
}

func TestStatusMailboxKept(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte(`* STATUS "INBOX" (MESSAGES 5 RECENT 0)` + "\r\n")
	if got := f.ProcessResponse(in); string(got) != string(in) {
		t.Errorf("expected keep, got %q", got)
	}
}

func TestSubfolderCascadeHidden(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte(`* LIST (\HasNoChildren) "/" "Trash/Old/2024"` + "\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop (cascade), got %q", got)
	}
}

func TestModifiedUTF7Decoded(t *testing.T) {
	// "Büro" is encoded on the wire as "B&APw-ro" in modified UTF-7.
	// Rules use plain UTF-8.
	f := mkFilter("Büro")
	in := []byte(`* LIST () "/" "B&APw-ro"` + "\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop after mUTF-7 decode, got %q", got)
	}
}

func TestINBOXNeverHiddenEvenIfRuled(t *testing.T) {
	// Belt-and-braces: the rules layer guarantees this, but the filter must
	// not bypass it.
	f := mkFilter("INBOX")
	in := []byte(`* LIST () "/" "INBOX"` + "\r\n")
	if string(f.ProcessResponse(in)) != string(in) {
		t.Error("INBOX must always pass through")
	}
}

func TestCheckCommandSelectHidden(t *testing.T) {
	f := mkFilter("Trash")
	cmd := []byte("A001 SELECT \"Trash\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected SELECT Trash to be blocked")
	}
	if !strings.Contains(resp, "NO") || !strings.Contains(resp, "MAILBOXUNAVAILABLE") {
		t.Errorf("unexpected response: %s", resp)
	}
}

func TestCheckCommandSelectVisible(t *testing.T) {
	f := mkFilter("Trash")
	cmd := []byte("A002 SELECT \"INBOX\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp != "" {
		t.Errorf("expected SELECT INBOX to pass, got: %s", resp)
	}
}

func TestCheckCommandRenameBothArgs(t *testing.T) {
	// RENAME should block if either source or destination is hidden
	f := mkFilter("Private")
	
	// Source hidden, destination visible - should block
	cmd1 := []byte("A003 RENAME \"Private\" \"Public\"\r\n")
	if resp := f.CheckCommand(cmd1); resp == "" {
		t.Error("expected RENAME Private->Public to be blocked (source hidden)")
	}
	
	// Source visible, destination hidden - should block
	cmd2 := []byte("A004 RENAME \"Public\" \"Private\"\r\n")
	if resp := f.CheckCommand(cmd2); resp == "" {
		t.Error("expected RENAME Public->Private to be blocked (dest hidden)")
	}
	
	// Both visible - should pass
	cmd3 := []byte("A005 RENAME \"Inbox\" \"Sent\"\r\n")
	if resp := f.CheckCommand(cmd3); resp != "" {
		t.Errorf("expected RENAME Inbox->Sent to pass, got: %s", resp)
	}
}

func TestCheckCommandCreateHidden(t *testing.T) {
	f := mkFilter("Secret")
	cmd := []byte("A006 CREATE \"Secret\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected CREATE Secret to be blocked")
	}
}

func TestCheckCommandDeleteHidden(t *testing.T) {
	f := mkFilter("OldMail")
	cmd := []byte("A007 DELETE \"OldMail\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected DELETE OldMail to be blocked")
	}
}

func TestCheckCommandCopyDestinationHidden(t *testing.T) {
	f := mkFilter("Archive")
	// COPY 1 TO \"Archive\"
	cmd := []byte("A008 COPY 1 \"Archive\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected COPY to Archive to be blocked")
	}
}

func TestCheckCommandSubscribeHidden(t *testing.T) {
	f := mkFilter("Newsletters")
	cmd := []byte("A009 SUBSCRIBE \"Newsletters\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected SUBSCRIBE Newsletters to be blocked")
	}
}

func TestCheckCommandQuotedMailbox(t *testing.T) {
	f := mkFilter("My Folder")
	cmd := []byte("A010 SELECT \"My Folder\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected SELECT \"My Folder\" to be blocked")
	}
}

func TestCheckCommandSubfolderCascade(t *testing.T) {
	f := mkFilter("Projects")
	// Projects/X should be hidden because Projects is hidden
	cmd := []byte("A011 SELECT \"Projects/X\"\r\n")
	resp := f.CheckCommand(cmd)
	if resp == "" {
		t.Error("expected SELECT Projects/X to be blocked (subfolder cascade)")
	}
}

func TestCaseInsensitiveResponseKeyword(t *testing.T) {
	f := mkFilter("Trash")
	in := []byte(`* list () "/" "Trash"` + "\r\n")
	if got := f.ProcessResponse(in); got != nil {
		t.Errorf("expected drop with lowercase 'list', got %q", got)
	}
}

func TestMalformedLinePassesThrough(t *testing.T) {
	// If the line looks like a LIST but we can't parse it, don't drop —
	// passthrough is the safer default.
	f := mkFilter("Trash")
	in := []byte("* LIST garbled\r\n")
	if got := f.ProcessResponse(in); string(got) != string(in) {
		t.Errorf("expected passthrough on malformed line, got %q", got)
	}
}
