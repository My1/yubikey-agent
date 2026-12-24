// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/piv"
)

const (
	bioStart = "00200096020100"
	bioPoll  = "8011000000"
	bioSign  = "0087119c267c2482008120abababababababababababababababababababababababababababababababab"
)

// bioCard returns a function that sends a command and returns the raw answer,
// or "not modeled".
func bioCard(t *testing.T) (*Card, func(cmd string) string) {
	t.Helper()
	card := New(FirmwareToken2R34Bio, 12345678)
	backend := NewBackend(card)
	readers, _ := backend.Readers()
	conn, err := backend.Connect(readers[0], piv.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(piv.ResetCard) })
	send := func(cmd string) string {
		t.Helper()
		raw, err := hex.DecodeString(cmd)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := conn.Transmit(raw)
		if errors.Is(err, ErrNotModeled) {
			return "not modeled"
		}
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return hex.EncodeToString(resp)
	}
	send("00a4040005a000000308")
	send("00c0000080")
	// The key in slot 9c, with the default policies of PIN always, touch never.
	card.managementAuth = true
	send("0047009c05ac03800111")
	send("00c0000000")
	return card, send
}

// TestToken2Bio replays the two scans observed on a key.
func TestToken2Bio(t *testing.T) {
	type step struct{ cmd, want string }
	before := []step{
		{"00f8000000", "6104"}, {"00c0000004", "123456789000"},
		{"00f7009600", "6103"}, {"00c0000003", "0101019000"},
		{"0020008000", "63c6"},
		{bioStart, "9100"}, {bioPoll, "9100"}, {bioPoll, "9100"}, {bioPoll, "9100"}, {bioPoll, "9100"},
	}
	run := func(t *testing.T, send func(string) string, steps []step) {
		t.Helper()
		for _, s := range steps {
			if got := send(s.cmd); got != s.want {
				t.Fatalf("%s: got %s, want %s", s.cmd, got, s.want)
			}
		}
	}

	t.Run("match", func(t *testing.T) {
		card, send := bioCard(t)
		run(t, send, before[:len(before)-1])
		card.SetFinger(EnrolledFinger)
		run(t, send, []step{{bioPoll, "9100"}, {bioPoll, "6110"}})
		if got := send("00c0000010"); len(got) != 2*16+4 || !strings.HasSuffix(got, "9000") {
			t.Errorf("result of the scan: %s", got)
		}
		if got := send(bioSign); !strings.HasPrefix(got, "61") {
			t.Errorf("signature after a match: %s", got)
		}
		send("00c0000000")
		run(t, send, []step{{bioSign, "6982"}, {"0020008000", "9000"}})
	})

	t.Run("no match", func(t *testing.T) {
		card, send := bioCard(t)
		run(t, send, before)
		card.SetFinger(UnknownFinger)
		run(t, send, []step{{bioPoll, "9100"}, {bioPoll, "63c4"}, {"0020008000", "63c6"}})
		run(t, send, []step{{bioSign, "6982"}})
		run(t, send, []step{{bioStart, "9100"}, {bioPoll, "9100"}, {bioPoll, "not modeled"}})
	})

	t.Run("YubiKey Bio command", func(t *testing.T) {
		_, send := bioCard(t)
		run(t, send, []step{{"0020009602030000", "6a80"}})
	})

	t.Run("not modeled", func(t *testing.T) {
		_, send := bioCard(t)
		run(t, send, []step{{bioPoll, "not modeled"}, {"0020009600", "not modeled"}})
		run(t, send, []step{{bioStart, "9100"}, {"0020008000", "not modeled"}})
		for range bioPollsSeen {
			run(t, send, []step{{bioPoll, "9100"}})
		}
		run(t, send, []step{{bioPoll, "not modeled"}})
	})

	t.Run("after a reset", func(t *testing.T) {
		_, send := bioCard(t)
		run(t, send, []step{{"00fb000000", "9000"}, {"00f7009600", "not modeled"}, {bioStart, "not modeled"}})
	})
}
