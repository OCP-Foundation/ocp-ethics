//go:build go1.27

package pq

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// Small-order and non-canonical Ed25519 public keys must be refused. Go's crypto/ed25519 accepts a trivial
// forgery under them, so this package rejects them explicitly. The shared vector file is the source of truth.

type weakFile struct {
	MessageHex string   `json:"message_hex"`
	Signature  string   `json:"signature_hex"`
	Keys       []string `json:"public_keys_hex"`
}

func loadWeak(t *testing.T) weakFile {
	t.Helper()
	raw, err := os.ReadFile(vectorPath("ed25519_weak_key_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var w weakFile
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestWeakKeyTableMatchesTheSharedVectorFile(t *testing.T) {
	w := loadWeak(t)
	if len(w.Keys) != 14 || len(weakEd25519Keys) != 14 {
		t.Fatalf("file has %d keys, table has %d", len(w.Keys), len(weakEd25519Keys))
	}
	for _, k := range w.Keys {
		raw, _ := hex.DecodeString(k)
		if _, ok := weakEd25519Keys[string(raw)]; !ok {
			t.Errorf("key %s missing from the table", k)
		}
	}
}

func TestEveryWeakKeyIsRefused(t *testing.T) {
	w := loadWeak(t)
	msg := unhex(t, w.MessageHex)
	forged := unhex(t, w.Signature)
	for _, k := range w.Keys {
		pub := unhex(t, k)
		if !IsWeakEd25519Key(pub) {
			t.Errorf("%s not flagged as weak", k[:12])
		}
		if edVerify(pub, msg, forged) {
			t.Errorf("%s accepted the forged signature", k[:12])
		}
		if Verify(msg, w.Signature, PublicKey{Classical: pub}, Policy{Phase: PhaseClassical}) {
			t.Errorf("%s accepted via the legacy path", k[:12])
		}
	}
}

func TestTheStandardLibraryWouldHaveAcceptedTheForgery(t *testing.T) {
	// Guards the guard: proves the shared forgery is meaningful for Go's own verifier.
	w := loadWeak(t)
	identity := unhex(t, "0100000000000000000000000000000000000000000000000000000000000000")
	if !ed25519.Verify(ed25519.PublicKey(identity), unhex(t, w.MessageHex), unhex(t, w.Signature)) {
		t.Skip("this Go version already rejects the identity key; the explicit check is then redundant but harmless")
	}
	if edVerify(identity, unhex(t, w.MessageHex), unhex(t, w.Signature)) {
		t.Fatal("the explicit weak-key check did not stop a forgery the standard library accepts")
	}
}

func TestNonCanonicalYIsRefusedEvenForNonTorsionPoints(t *testing.T) {
	for off := 0; off <= 18; off++ {
		pub := make([]byte, 32) // y = p + off (little endian): 2^255 - 19 + off
		for i := range pub {
			pub[i] = 0xff
		}
		pub[31] = 0x7f
		pub[0] = byte(0xed + off)
		if off > 18 {
			t.Fatal("unreachable")
		}
		if !IsWeakEd25519Key(pub) {
			t.Errorf("y = p+%d not refused", off)
		}
	}
	almost := make([]byte, 32) // y = p - 1 + ... canonical but < p must NOT be flagged by the y >= p rule
	for i := range almost {
		almost[i] = 0xff
	}
	almost[31] = 0x7f
	almost[0] = 0xec
	// y = p-1 is a small-order point, so it IS weak, but through the table, not the range rule:
	if _, inTable := weakEd25519Keys[string(almost)]; !inTable {
		t.Error("y = p-1 must be in the small-order table")
	}
	if !IsWeakEd25519Key(nil) || !IsWeakEd25519Key([]byte{1, 2, 3}) {
		t.Error("keys of the wrong length must be weak")
	}
}

func TestHonestKeysAreNotFlaggedAndStillVerify(t *testing.T) {
	for i := 0; i < 50; i++ {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		if IsWeakEd25519Key(pub) {
			t.Fatalf("an honest random key was flagged weak: %x", pub)
		}
		sig := ed25519.Sign(priv, []byte("m"))
		if !edVerify(pub, []byte("m"), sig) || edVerify(pub, []byte("other"), sig) {
			t.Fatal("honest verification broken")
		}
	}
}

func TestHybridVerificationRefusesAWeakClassicalKey(t *testing.T) {
	k := mustKey(t, 60, 61, MLDSA65)
	sig, _ := Sign([]byte("m"), k, PhaseHybrid)
	weak := PublicKey{Classical: unhex(t, "0100000000000000000000000000000000000000000000000000000000000000"), PostQuantum: k.Public().PostQuantum}
	if Verify([]byte("m"), sig, weak, Policy{Phase: PhaseHybrid}) {
		t.Error("phase 1 accepted a weak classical key")
	}
	if Verify([]byte("m"), sig, weak, Policy{Phase: PhaseStrict}) {
		t.Error("phase 3 requires both halves, so a weak classical key must be refused")
	}
	if !Verify([]byte("m"), sig, weak, Policy{Phase: PhaseStrict, PQOnly: true}) {
		t.Error("explicit PQOnly opt-in does not use the classical half, so the PQ half alone should verify")
	}
}
