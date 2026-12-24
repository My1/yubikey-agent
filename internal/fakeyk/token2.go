// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"strconv"
	"sync"
	"time"
)

// FirmwareToken2R34 models a Token2 PIN+ R3.4 key, which is not a YubiKey but
// has a PIV applet with most of Yubico's extensions.
//
// It was observed on a key with PIV applet 5.112.0 over USB on Linux. The only
// exception is closing connections, which follows macOS PC/SC as for the other
// profiles.
var FirmwareToken2R34 = &Firmware{
	token2:               true,
	version:              [3]byte{5, 112, 0},
	chunk:                256,
	moreZero:             true,
	serialInPIV:          true,
	metadata:             true,
	aesManagementKey:     true,
	tdesManagementKey:    true,
	defaultManagementAlg: algAES192,
	ed25519:              true,
	x25519:               true,
	pinPolicyNever:       true,
	logout:               true,
	wrongPINForgets:      true,
	maxCommand:           4105, // an object of 4096 bytes
	storage:              991 * token2Block,
}

const (
	// token2MaxTries is the number of PIN and PUK tries.
	token2MaxTries = 6
	// token2Block is the allocation unit of data objects, whose value takes up
	// whole blocks with no visible overhead.
	token2Block = 128
	// token2IdleLoses is how long after the last connection closed the PIN was
	// found to be lost. It was still verified on an immediate reconnection.
	token2IdleLoses = 4 * time.Second

	// token2TouchCached and token2TouchExpired bound how long a touch is
	// remembered for TouchPolicyCached: it was still valid at the former, and no
	// longer at the latter. The limit is probably 15 seconds, regardless of
	// signatures made in between.
	token2TouchCached  = 13 * time.Second
	token2TouchExpired = 18 * time.Second

	objectCHUID = 0x5fc102
	objectCCC   = 0x5fc107
)

var (
	token2PIN           = [8]byte{'8', '6', '5', '3', '6', '2', 0xff, 0xff}
	token2PUK           = [8]byte{'8', '6', '5', '3', '6', '2', '8', '6'}
	token2ManagementKey = bytes.Repeat([]byte{0x86, 0x53, 0x62}, 8)

	token2Discovery = []byte{
		0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10,
		0x00, 0x01, 0x00, 0x5f, 0x2f, 0x02, 0x4c, 0x00,
	}

	// token2CCC is the Card Capability Container after a RESET.
	token2CCC = []byte{
		0xf0, 0x00, 0xf1, 0x00, 0xf2, 0x00, 0xf3, 0x00, 0xf4, 0x00, 0xf5, 0x01, 0x10, 0xf6, 0x00,
		0xf7, 0x00, 0xfa, 0x00, 0xfb, 0x00, 0xfc, 0x00, 0xfd, 0x00, 0xfe, 0x00,
	}
)

// token2Application is the response to SELECT of the PIV applet: the label
// "Token2 R3.4", followed by the supported algorithms.
var token2Application = func() []byte {
	b := encodeTLV(0x4f, []byte{0x00, 0x00, 0x10, 0x00, 0x01, 0x00})
	b = append(b, encodeTLV(0x79, encodeTLV(0x4f, aidPIV))...)
	b = append(b, encodeTLV(0x50, []byte("Token2 R3.4"))...)
	for _, alg := range []byte{0x03, 0x08, 0x0a, 0x0c, 0x07, 0x05, 0x16, 0x11, 0x14, 0x2e, 0xe0, 0xe1} {
		b = append(b, encodeTLV(0xac, []byte{0x80, 0x01, alg, 0x06, 0x01, 0x00})...)
	}
	return encodeTLV(0x61, b)
}()

// token2Serial encodes the serial number like GET SERIAL does: the last eight
// digits of the one printed on the key, as BCD.
func token2Serial(serial uint32) ([]byte, error) {
	v, err := strconv.ParseUint(strconv.FormatUint(uint64(serial), 10), 16, 32)
	if err != nil {
		return nil, notModeled("serial number %d, of more than eight digits", serial)
	}
	return be32(uint32(v)), nil
}

func (c *Card) token2Dispatch(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if ins == insSelect {
		return c.token2Select(p1, p2, data)
	}
	if c.applet == appletOpenPGP {
		switch {
		case ins == insGetVersion:
			return nil, swInsNotSupported, nil
		case ins == insVerify && p1 == 0x00 && p2 == 0x80 && len(data) == 0:
			return nil, swIncorrectP1P2, nil
		}
		return nil, 0, notModeled("OpenPGP application instruction %#02x", ins)
	}
	// PIV is selected by default after a reset.
	return c.token2PIV(ins, p1, p2, data)
}

func (c *Card) token2Select(p1, p2 byte, aid []byte) ([]byte, uint16, error) {
	if p1 != 0x04 || p2 != 0x00 {
		return nil, 0, notModeled("SELECT with parameters %#02x %#02x", p1, p2)
	}
	switch {
	case hasPrefix(aid, aidPIV):
		c.applet = appletPIV
		return token2Application, swOK, nil
	case hasPrefix(aid, aidOpenPGP):
		c.applet = appletOpenPGP
		c.pivSession = pivSession{}
		return nil, swOK, nil
	case hasPrefix(aid, aidOTP), hasPrefix(aid, aidManagement), hasPrefix(aid, aidNone):
		return nil, swFileNotFound, nil
	}
	return nil, 0, notModeled("SELECT of application %x", aid)
}

func (c *Card) token2PIV(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	switch ins {
	case insVerify:
		return c.token2Verify(p1, p2, data)
	case insChangeReference:
		return c.token2ChangeReference(p1, p2, data)
	case insResetRetry:
		return c.token2ResetRetry(p1, p2, data)
	case insAuthenticate:
		if p2 == keyManagement {
			return c.authenticateManagement(p1, data)
		}
		resp, sw, err := c.authenticate(p1, p2, data)
		// Only a signature with PIN policy "always" uses up the PIN.
		if s := c.slots[p2]; err == nil && sw == swOK && s.pinPolicy == pinPolicyAlways {
			c.pinAge = pinStale
		}
		return resp, sw, err
	case insReset:
		if !c.managementAuth && (c.pinTries != 0 || c.pukTries != 0) {
			return nil, swConditionsNotMet, nil
		}
		// The management key stays authenticated.
		auth := c.managementAuth
		c.resetPIV()
		c.managementAuth = auth
		return nil, swOK, nil
	case insMoveKey:
		// Slots can only be emptied by RESET.
		return nil, swInsNotSupported, nil
	case insGetMetadata:
		if len(data) > 0 {
			if p1 != 0x00 || !validSlot(p2) {
				return nil, 0, notModeled("GET METADATA of %#02x %#02x with data %x", p1, p2, data)
			}
			return nil, swIncorrectData, nil
		}
	case insNone:
		return nil, swOK, nil
	}
	return c.pivCommand(ins, p1, p2, data)
}

// keyBiometric is the reference for fingerprint verification, which is not a key
// slot. YubiKey Bio uses it too, but with different metadata.
const keyBiometric = 0x96

// token2HasMetadata reports whether GET METADATA knows ref. Any other one is
// refused with swIncorrectP1P2, including 0x99.
func token2HasMetadata(ref byte) bool {
	switch ref {
	case keyPIN, keyPUK, keyBiometric, keyManagement, keyAttestation:
		return true
	}
	return validSlot(ref)
}

// token2PINRejected reports whether new is not accepted as a PIN, or as a PUK,
// which also needs to be eight characters long.
//
// PINs are 6-8 ASCII characters, of at least two classes out of digits,
// lowercase letters, uppercase letters, and anything else. PINs of digits only
// are accepted too, unless they are a palindrome, count up or down by one from
// start to end, or have the same digit four times in a row.
func token2PINRejected(new [8]byte, puk bool) bool {
	if !validPIN(new) {
		return true
	}
	pin := bytes.TrimRight(new[:], "\xff")
	if puk && len(pin) != 8 {
		return true
	}
	classes := make(map[string]bool)
	for _, b := range pin {
		switch {
		case b >= 0x80:
			return true
		case b >= '0' && b <= '9':
			classes["digit"] = true
		case b >= 'a' && b <= 'z':
			classes["lower"] = true
		case b >= 'A' && b <= 'Z':
			classes["upper"] = true
		default:
			classes["other"] = true
		}
	}
	if len(classes) > 1 {
		return false
	}
	if !classes["digit"] {
		return true
	}
	reversed := slices.Clone(pin)
	slices.Reverse(reversed)
	if bytes.Equal(pin, reversed) {
		return true
	}
	up, down, run := true, true, 1
	for i := 1; i < len(pin); i++ {
		up = up && pin[i] == pin[i-1]+1
		down = down && pin[i] == pin[i-1]-1
		if pin[i] != pin[i-1] {
			run = 0
		}
		if run++; run == 4 {
			return true
		}
	}
	return up || down
}

func (c *Card) token2Verify(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if c.fw.bio && p2 == keyBiometric {
		return c.bioVerify(p1, data)
	}
	switch {
	case p1 == 0x00 && p2 == keyPUK && len(data) == 8:
		// Unlike YubiKeys, the PUK can be verified like the PIN.
		if c.pukTries <= 1 {
			return nil, 0, notModeled("VERIFY of the PUK with %d tries left", c.pukTries)
		}
		if [8]byte(data) != c.puk {
			c.pukTries--
			return nil, wrong(c.pukTries), nil
		}
		c.pukTries = token2MaxTries
		return nil, swOK, nil

	case p1 == 0x00 && p2 == 0x96 && bytes.Equal(data, []byte{0x03, 0x00}):
		return nil, swReferenceDataMissing, nil // no biometrics
	}
	resp, sw, err := c.verify(p1, p2, data)
	if err == nil && sw == swOK && len(data) == 8 {
		c.pinAge = pinFresh
	}
	return resp, sw, err
}

func (c *Card) token2ChangeReference(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0x00 || (p2 != keyPIN && p2 != keyPUK) || (len(data) != 16 && len(data) != 8) {
		return nil, 0, notModeled("CHANGE REFERENCE DATA with parameters %#02x %#02x and %d bytes", p1, p2, len(data))
	}
	if len(data) == 8 {
		return nil, swIncorrectData, nil
	}
	ref, tries := &c.pin, &c.pinTries
	if p2 == keyPUK {
		ref, tries = &c.puk, &c.pukTries
	}
	old, new := [8]byte(data[:8]), [8]byte(data[8:])
	if *tries == 0 {
		return nil, swAuthMethodBlocked, nil
	}
	if old != *ref {
		*tries--
		if p2 == keyPIN {
			c.pinVerified = false
		}
		return nil, wrong(*tries), nil
	}
	// The right old value restores the tries even if the new one is refused.
	*tries = token2MaxTries
	if token2PINRejected(new, p2 == keyPUK) {
		return nil, swIncorrectData, nil
	}
	*ref = new
	if p2 == keyPIN {
		// Changing the PIN also verifies it.
		c.pinVerified = true
		c.pinAge = pinFresh
	}
	return nil, swOK, nil
}

func (c *Card) token2ResetRetry(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0x00 || p2 != keyPIN || len(data) != 16 {
		return nil, 0, notModeled("RESET RETRY COUNTER with parameters %#02x %#02x and %d bytes", p1, p2, len(data))
	}
	puk, pin := [8]byte(data[:8]), [8]byte(data[8:])
	if c.pukTries == 0 {
		return nil, swAuthMethodBlocked, nil
	}
	if puk != c.puk {
		c.pukTries--
		c.pinVerified = false
		return nil, wrong(c.pukTries), nil
	}
	c.pukTries = token2MaxTries
	if token2PINRejected(pin, false) {
		return nil, swIncorrectData, nil
	}
	c.pin = pin
	c.pinTries = token2MaxTries
	c.pinVerified = false
	return nil, swOK, nil
}

// token2Policies parses the policies in the template of GENERATE ASYMMETRIC
// KEY PAIR into s. The touch policy is in tag B0 rather than in Yubico's AB,
// which is accepted if it doesn't ask for a touch, and then ignored.
func token2Policies(s *slot, slot byte, objs []tlv) (sw uint16, err error) {
	s.pinPolicy, s.touchPolicy = FirmwareToken2R34.defaultPolicies(slot)
	for _, o := range objs {
		if len(o.value) != 1 {
			return 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with %d bytes in tag %02x", len(o.value), o.tag)
		}
		v := o.value[0]
		switch {
		case o.tag == 0x80:
			s.alg = v
		case o.tag == 0xaa && v >= pinPolicyNever && v <= pinPolicyAlways:
			s.pinPolicy = v
		case o.tag == 0xb0 && v >= touchPolicyNever && v <= touchPolicyCached:
			s.touchPolicy = v
		case o.tag == 0xab && v <= touchPolicyNever:
		case (o.tag == 0xaa || o.tag == 0xab || o.tag == 0xb0) && v != 0:
			return swFunctionNotSupported, nil
		default:
			return 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with %02x in tag %02x", v, o.tag)
		}
	}
	return swOK, nil
}

// token2Object returns SW 9000 if the object exists on the card or can be
// written, or else the status word of both GET DATA and PUT DATA.
func token2Object(id uint32) (uint16, error) {
	switch prefix, low := id>>8, byte(id); {
	case prefix == 0x5fff && low >= 0x50 && low <= 0x77:
		return swSecurityStatus, nil
	case prefix == 0x5fff, prefix == 0x5fc1 && low <= 0x7f:
		return swOK, nil
	case prefix == 0x5fa1, prefix == 0x5fa0, prefix == 0x5f00:
		// In particular, the piv-data objects of age-plugin-yubikey can't be used.
		return swFileNotFound, nil
	}
	return 0, notModeled("data object %06x", id)
}

func (c *Card) token2PutObject(id uint32, value []byte) (uint16, error) {
	if sw, err := token2Object(id); err != nil || sw != swOK {
		return sw, err
	}
	if id == objectCHUID {
		// The CHUID survives RESET, and can only be changed once after each.
		if c.chuidWritten {
			return swFunctionNotSupported, nil
		}
		c.chuidWritten = true
		c.chuid = bytes.Clone(value)
		return swOK, nil
	}
	used := token2Blocks(c.chuid) + token2Blocks(value)
	for other, obj := range c.objects {
		if other != id {
			used += token2Blocks(obj)
		}
	}
	if used*token2Block > c.fw.storage {
		return swNotEnoughMemory, nil
	}
	if len(value) == 0 {
		delete(c.objects, id)
	} else {
		c.objects[id] = bytes.Clone(value)
	}
	return swOK, nil
}

func token2Blocks(value []byte) int {
	return (len(value) + token2Block - 1) / token2Block
}

// token2AttestationKey is like attestationKey.
var token2AttestationKey = sync.OnceValue(func() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
})

var (
	token2NotBefore = time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC)
	token2NotAfter  = time.Date(2044, 7, 1, 0, 0, 0, 0, time.UTC)
)

// token2InitAttestation is like initAttestation. (On real hardware, the
// certificate is signed by Token2's CA.)
func (c *Card) token2InitAttestation() {
	serial := make([]byte, 8)
	rand.Read(serial)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject: pkix.Name{
			Country:            []string{"CH"},
			Organization:       []string{"TOKEN2"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         "TOKEN2 PIV F9 Certificate",
		},
		NotBefore:             token2NotBefore,
		NotAfter:              token2NotAfter,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 66563, 3, 3}, Value: []byte{3, 4, 0}},
		},
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "TOKEN2 PIV CA"}}
	key := token2AttestationKey()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), key)
	if err != nil {
		panic(err)
	}
	c.attestCert = der
}

// token2Attest is like attest. The certificate has no extensions, so it says
// nothing about the serial number and the policies.
func (c *Card) token2Attest(p1, p2 byte) ([]byte, uint16, error) {
	if p2 != 0x00 {
		return nil, 0, notModeled("ATTEST with parameters %#02x %#02x", p1, p2)
	}
	if !validSlot(p1) {
		if p1 != 0x99 && p1 != keyAttestation {
			return nil, 0, notModeled("ATTEST of %#02x", p1)
		}
		return nil, swIncorrectP1P2, nil
	}
	s := c.slots[p1]
	if s == nil {
		return nil, swIncorrectData, nil
	}
	parent, err := x509.ParseCertificate(c.attestCert)
	if err != nil {
		return nil, 0, err
	}
	// The key identifier would add an extension.
	parent.SubjectKeyId = nil
	serial := make([]byte, 16)
	rand.Read(serial)
	tmpl := &x509.Certificate{
		SerialNumber:       new(big.Int).SetBytes(serial),
		Subject:            pkix.Name{CommonName: "PIVApplet Attestation " + string(bytes.ToUpper([]byte(strconv.FormatUint(uint64(p1), 16))))},
		NotBefore:          token2NotBefore,
		NotAfter:           token2NotAfter,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, s.key.Public(), token2AttestationKey())
	if err != nil {
		return nil, 0, err
	}
	return der, swOK, nil
}

// attestationPublicKey returns the algorithm and the public key of slot F9.
func (f *Firmware) attestationPublicKey() (alg byte, key crypto.PublicKey) {
	if f.token2 {
		return algECCP256, token2AttestationKey().Public()
	}
	return algRSA2048, attestationKey().Public()
}

// defaults returns the factory PIN, PUK, and management key, and the number of
// PIN and PUK tries.
func (f *Firmware) defaults() (pin, puk [8]byte, managementKey []byte, tries int) {
	if f.token2 {
		return token2PIN, token2PUK, token2ManagementKey, token2MaxTries
	}
	return defaultPIN, defaultPUK, defaultManagementKey, maxTries
}

// token2Touch records a touch, and whether the operation it was for succeeded.
func (c *Card) token2Touch(ok bool) {
	c.touches++
	c.touchSeen, c.touchSeenAt = true, c.now
	if ok {
		c.touchCached, c.touchAt = true, c.now
	}
}

// token2TouchIsCached reports whether a key with TouchPolicyCached can be used
// without another touch. Unlike on YubiKeys, a touch for any key counts,
// whatever its touch policy.
func (c *Card) token2TouchIsCached() (bool, error) {
	switch {
	case c.touchCached && c.now-c.touchAt < token2TouchCached:
		return true, nil
	case c.touchSeen && c.now-c.touchSeenAt < token2TouchExpired:
		// Also after a touch for a failed operation or before a power loss.
		return false, notModeled("touch policy \"cached\" %v after a touch", c.now-c.touchSeenAt)
	}
	return false, nil
}
