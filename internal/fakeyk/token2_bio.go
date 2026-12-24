// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import "crypto/rand"

// FirmwareToken2R34Bio models a Token2 PIN+ Bio3 R3.4 key, with an enrolled
// fingerprint and with fingerprints accepted by the PIV applet.
//
// Only reading, one scan that matched, and one that did not, were observed on
// such a key. Everything else is assumed to be like on [FirmwareToken2R34], as
// all the answers that were compared are the same, except for the serial number
// and the setting that enables fingerprints.
//
// PIV uses the fingerprints of the FIDO2 applet, which is not modeled. A FIDO2
// reset turns the setting off.
var FirmwareToken2R34Bio = func() *Firmware {
	fw := *FirmwareToken2R34
	fw.bio = true
	return &fw
}()

// Finger is what is on the fingerprint sensor of a Token2 Bio key.
type Finger int

const (
	// NoFinger leaves scans waiting.
	NoFinger Finger = iota
	// EnrolledFinger matches.
	EnrolledFinger
	// UnknownFinger does not match.
	UnknownFinger
)

const (
	// insPollScan, with class byte 0x80, asks for the result of a fingerprint
	// scan. Real hardware answers after about 750 ms if there is none yet.
	insPollScan = 0x11
	// swScanning is the status while a scan is waiting for a finger.
	swScanning = 0x9100

	// bioTries is the number of fingerprint attempts, separate from the PIN's.
	// It's inferred from four being left after the first failed one.
	bioTries = 5
	// bioPollsSeen is how many polls in a row were seen to answer swScanning.
	bioPollsSeen = 5
)

// bioState is the state of fingerprint verification.
type bioState struct {
	finger Finger
	// failed is whether a scan did not match. It's not known what the counter
	// does after that.
	failed bool
	// reset is whether the PIV applet was reset, which has an unknown effect on
	// the setting that enables fingerprints.
	reset bool
}

// SetFinger puts a finger on the sensor of a [FirmwareToken2R34Bio] card, or
// takes it off. The default is [NoFinger].
//
// A finger is only noticed by the first poll after the scan started, and the
// result is returned by the second one.
func (c *Card) SetFinger(f Finger) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bio.finger = f
}

// bioVerify handles VERIFY for keyBiometric on a Token2 Bio key. The same
// command also sets whether fingerprints are enabled, which is not modeled.
func (c *Card) bioVerify(p1 byte, data []byte) ([]byte, uint16, error) {
	if c.bio.reset {
		return nil, 0, notModeled("fingerprint VERIFY after a RESET")
	}
	switch {
	case p1 == 0x00 && string(data) == "\x03\x00":
		// This is how to start a scan on YubiKey Bio.
		return nil, swIncorrectData, nil
	case p1 == 0x00 && string(data) == "\x01\x00":
		if c.pinVerified || c.pinTries != c.fw.MaxTries() {
			return nil, 0, notModeled("fingerprint scan with the PIN verified or after wrong PINs")
		}
		c.scanning, c.scanPolls, c.scanFinger = true, 0, NoFinger
		return nil, swScanning, nil
	}
	return nil, 0, notModeled("fingerprint VERIFY with P1 %#02x and %d bytes", p1, len(data))
}

// pollScan handles the command that asks for the result of a scan.
func (c *Card) pollScan(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if !c.scanning || p1 != 0x00 || p2 != 0x00 || len(data) != 0 {
		return nil, 0, notModeled("fingerprint poll with parameters %#02x %#02x, scanning: %v", p1, p2, c.scanning)
	}
	switch c.scanFinger {
	case EnrolledFinger:
		c.scanning = false
		c.pinVerified, c.pinAge = true, pinFresh
		// It's not known what this is.
		out := make([]byte, 16)
		rand.Read(out)
		return out, swOK, nil
	case UnknownFinger:
		c.scanning = false
		if c.bio.failed {
			return nil, 0, notModeled("more than one fingerprint that does not match")
		}
		c.bio.failed = true
		return nil, wrong(bioTries - 1), nil
	}
	if c.scanPolls++; c.scanPolls > bioPollsSeen {
		return nil, 0, notModeled("fingerprint scan with no finger for more than %d polls", bioPollsSeen)
	}
	c.scanFinger = c.bio.finger
	return nil, swScanning, nil
}
