// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"filippo.io/yubikey-agent/internal/piv"
)

// token2Conn connects to card, selects PIV, and returns a function that sends a
// command and compares the response, with all GET RESPONSE parts joined. An
// empty want is not compared.
func token2Conn(t *testing.T, card *Card) func(what, cmd, want string) {
	t.Helper()
	backend := NewBackend(card)
	readers, _ := backend.Readers()
	conn, err := backend.Connect(readers[0], piv.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(piv.ResetCard) })
	send := func(what, cmd, want string) {
		t.Helper()
		raw, err := hex.DecodeString(strings.ReplaceAll(cmd, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := conn.Transmit(raw)
		var data []byte
		for err == nil && resp[len(resp)-2] == 0x61 {
			data = append(data, resp[:len(resp)-2]...)
			resp, err = conn.Transmit([]byte{0x00, insGetResponse, 0x00, 0x00, resp[len(resp)-1]})
		}
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := hex.EncodeToString(append(data, resp...)); want != "" && got != strings.ReplaceAll(want, " ", "") {
			t.Errorf("%s: %s: got %s, want %s", what, cmd, got, want)
		}
	}
	send("SELECT", "00a4040005a000000308", "")
	return send
}

func pinHex(pin string) string {
	b := append([]byte(pin), bytes.Repeat([]byte{0xff}, 8-len(pin))...)
	return hex.EncodeToString(b)
}

// TestToken2Refused verifies commands that Token2 keys refuse with a known
// status, while on YubiKeys they are not modeled. See [TestNotModeled].
func TestToken2Refused(t *testing.T) {
	send := token2Conn(t, New(FirmwareToken2R34, 1))
	send("RESET while PIN and PUK are not blocked", "00fb0000", "6985")
	send("GET RESPONSE with no pending data", "00c0000000", "6985")
	send("biometric VERIFY", "00200096020300", "6a88")
	send("DELETE KEY", "00f6ff9a", "6d00")
	send("MOVE KEY", "00f6839a", "6d00")
}

// TestToken2Serial verifies that the serial number is the last eight digits of
// the printed one as BCD.
func TestToken2Serial(t *testing.T) {
	send := token2Conn(t, New(FirmwareToken2R34, 2345678))
	send("GET SERIAL", "00f8000000", "02345678 9000")
}

// TestToken2PINRule verifies which new PINs and PUKs are refused.
func TestToken2PINRule(t *testing.T) {
	for _, tt := range []struct {
		new      string
		pin, puk bool
	}{
		{"865362", true, false}, // the PUK is always 8 characters
		{"86536286", true, true},
		{"hunter22", true, true},
		{"hunter1", true, false},
		{"test12", true, false},
		{"abcdefg1", true, true},
		{"testtest", false, false}, // only one kind of character
		{"HUNTERHU", false, false},
		{"hunTER", true, false},
		{"123456", false, false}, // sequences
		{"87654321", false, false},
		{"123321", false, false}, // palindromes
		{"12344321", false, false},
		{"111123", false, false}, // four equal digits
	} {
		for _, puk := range []bool{false, true} {
			send := token2Conn(t, New(FirmwareToken2R34, 1))
			what, p2, old, want := "PIN", "80", "865362", tt.pin
			if puk {
				what, p2, old, want = "PUK", "81", "86536286", tt.puk
			}
			sw := "6a80"
			if want {
				sw = "9000"
			}
			send("new "+what+" "+tt.new, "002400"+p2+"10"+pinHex(old)+pinHex(tt.new), sw)
		}
	}
}

// TestToken2PINState verifies when the PIN counts as verified.
func TestToken2PINState(t *testing.T) {
	send := token2Conn(t, New(FirmwareToken2R34, 1))
	send("PIN status", "00200080", "63c6")
	send("change the PIN", "0024008010"+pinHex("865362")+pinHex("hunter22"), "9000")
	send("a changed PIN is verified", "00200080", "9000")
	send("wrong old PIN", "0024008010"+pinHex("865362")+pinHex("hunter33"), "63c5")
	send("which clears it", "00200080", "63c5")
	send("set the PIN with the PUK", "002c008010"+pinHex("86536286")+pinHex("hunter33"), "9000")
	send("which doesn't verify it", "00200080", "63c6")
}

// TestToken2CHUID verifies that the CHUID can be written once per RESET, which
// keeps it.
func TestToken2CHUID(t *testing.T) {
	const get, put = "00cb3fff055c035fc102", "00db3fff085c035fc1025301"
	card := New(FirmwareToken2R34, 1)
	send := token2Conn(t, card)
	card.managementAuth = true
	send("first write", put+"01", "9000")
	send("second write", put+"02", "6a81")
	send("read", get, "530101 9000")
	send("RESET", "00fb0000", "9000")
	send("read after RESET", get, "530101 9000")
	send("write after RESET", put+"03", "9000")
}

// TestToken2TouchPolicy verifies that the touch policy is only read from tag B0.
func TestToken2TouchPolicy(t *testing.T) {
	for _, tt := range []struct{ tag, sw string }{
		{"b00101", "9000"}, {"b00102", "9000"}, {"b00103", "9000"}, {"b00104", "6a81"},
		{"ab0101", "9000"}, {"ab0102", "6a81"}, {"ab0103", "6a81"},
	} {
		card := New(FirmwareToken2R34, 1)
		send := token2Conn(t, card)
		card.managementAuth = true
		want := tt.sw
		if want == "9000" {
			want = "" // starts with the public key
		}
		send("GENERATE", "0047009a0bac09800111aa0102"+tt.tag, want)
		if (card.slots[0x9a] != nil) != (tt.sw == "9000") {
			t.Errorf("touch policy %s: key made: %v, want %s", tt.tag, card.slots[0x9a] != nil, tt.sw)
		}
	}
}

// TestToken2Metadata verifies the order of the tries, with the remaining ones
// first, and the factory management key, which is binary rather than the text of
// the default PIN.
func TestToken2Metadata(t *testing.T) {
	card := New(FirmwareToken2R34, 1)
	send := token2Conn(t, card)
	send("wrong PIN", "0020008008"+pinHex("123456"), "63c5")
	send("PIN metadata", "00f70080", "0101ff 050101 06020506 9000")
	send("PUK metadata", "00f70081", "0101ff 050101 06020606 9000")
	send("management key metadata", "00f7009b", "01010a 050101 9000")
	if got := hex.EncodeToString(card.managementKey); got != strings.Repeat("865362", 8) {
		t.Errorf("the management key is %s", got)
	}
}

// TestToken2EmptySlots verifies the answers for every reference on a new card.
// Empty slots have metadata, unlike on YubiKeys.
func TestToken2EmptySlots(t *testing.T) {
	send := token2Conn(t, New(FirmwareToken2R34, 1))
	for ref := range 0x100 {
		want := "6a86"
		switch {
		case ref >= 0x82 && ref <= 0x95, ref == 0x9a, ref == 0x9c, ref == 0x9d, ref == 0x9e:
			want = "02020000 9000"
			send("ATTEST", fmt.Sprintf("00f9%02x00", ref), "6a80")
			send("sign", fmt.Sprintf("008711%02x067c0482008100", ref), "6a80")
			send("GET METADATA with data", fmt.Sprintf("00f700%02x0100", ref), "6a80")
		case ref == 0x80, ref == 0x81:
			want = "0101ff 050101 06020606 9000"
		case ref == 0x96:
			want = "010100 9000"
		case ref == 0x9b:
			want = "01010a 050101 9000"
		case ref == 0xf9:
			want = "" // public key of the attestation key
		}
		send("GET METADATA", fmt.Sprintf("00f700%02x", ref), want)
	}
	send("GET METADATA with another P1", "00f7019a", "6a86")
}

// TestToken2TouchFirst verifies that a key that needs a touch asks for it even
// when the algorithm is wrong.
// TestToken2Touch follows what was measured with a person touching the key.
func TestToken2Touch(t *testing.T) {
	card := New(FirmwareToken2R34, 1)
	backend := NewBackend(card)
	readers, _ := backend.Readers()
	conn, err := backend.Connect(readers[0], piv.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(piv.ResetCard)
	status := func(cmd string) (string, error) {
		t.Helper()
		raw, err := hex.DecodeString(strings.ReplaceAll(cmd, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := conn.Transmit(raw)
		if err != nil {
			return "", err
		}
		if resp[len(resp)-2] == 0x61 {
			return "9000", nil
		}
		return hex.EncodeToString(resp[len(resp)-2:]), nil
	}
	send := func(cmd string) {
		t.Helper()
		if sw, err := status(cmd); err != nil || sw != "9000" {
			t.Fatalf("%s: %s, %v", cmd, sw, err)
		}
	}
	const digest = "267c2482008120abababababababababababababababababababababababababababababababab"
	touches := 0
	sign := func(what, algSlot, want string, touch bool) {
		t.Helper()
		if touch {
			touches++
		}
		if sw, err := status("0087" + algSlot + digest); err != nil || sw != want {
			t.Errorf("%s: got %s, %v, want %s", what, sw, err, want)
		}
		if got := card.Touches(); got != touches {
			t.Errorf("%s: %d touches so far, want %d", what, got, touches)
		}
	}
	unknown := func(what, algSlot string) {
		t.Helper()
		if _, err := status("0087" + algSlot + digest); !errors.Is(err, ErrNotModeled) {
			t.Errorf("%s: got %v, want ErrNotModeled", what, err)
		}
	}
	const verify = "0020008008 383635333632ffff"

	send("00a4040005a000000308")
	card.managementAuth = true
	send("004700900bac09800111aa0102b00102") // PIN once, touch always
	send("004700910bac09800111aa0103b00102") // PIN always, touch always
	send("004700920bac09800111aa0102b00103") // PIN once, touch cached
	send("004700930bac09800111aa0102b00103") // PIN once, touch cached
	send("004700940bac09800111aa0101b00102") // PIN never, touch always

	sign("no PIN, PIN policy never", "1194", "9000", true)
	sign("no PIN, PIN policy once", "1190", "6982", true)
	send(verify)
	sign("PIN policy once", "1190", "9000", true)
	sign("wrong algorithm", "1490", "6a80", true)
	send(verify)
	sign("fresh PIN, PIN policy always", "1191", "9000", true)
	sign("used PIN, PIN policy always", "1191", "6982", true)

	sign("cached after a touch for another key", "1192", "9000", false)
	sign("another cached key", "1193", "9000", false)
	card.Advance(token2TouchCached - time.Second)
	sign("cached for a while", "1192", "9000", false)
	card.Advance(time.Second)
	unknown("about to expire", "1192")
	card.Advance(token2TouchExpired - token2TouchCached)
	card.SetTouch(false)
	sign("expired in spite of being used", "1192", "6600", false)
	card.SetTouch(true)
	sign("touched again", "1192", "9000", true)

	card.Advance(token2TouchExpired)
	sign("wrong algorithm", "1490", "6a80", true)
	unknown("cached after a touch for a failed operation", "1192")
}

func TestToken2TouchFirst(t *testing.T) {
	card := New(FirmwareToken2R34, 1)
	card.SetTouch(false)
	send := token2Conn(t, card)
	card.managementAuth = true
	digest := "267c2482008120" + strings.Repeat("ab", 32)
	send("GENERATE with touch", "0047009a0bac09800114aa0102b00102", "")
	send("GENERATE without touch", "0047009c0bac09800114aa0102b00101", "")
	send("wrong algorithm with touch", "0087119a"+digest, "6600")
	send("wrong algorithm without touch", "0087119c"+digest, "6a80")
}
