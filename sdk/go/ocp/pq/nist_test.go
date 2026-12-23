//go:build go1.27

package pq

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// NIST ACVP known-answer tests for ML-DSA (FIPS 204) against Go's crypto/mldsa. Vectors:
// tests/vectors/nist_acvp_pq_subset.json at the repository root (shared with the other SDKs).
//
// Not reproducible here: NIST's deterministic signature GENERATION vectors use expanded secret keys, but
// crypto/mldsa only loads 32-byte seeds (the Rust SDK can load expanded keys and reproduces them byte for byte).

type nistFile struct {
	KeyGen []struct {
		Alg  string `json:"alg"`
		Seed string `json:"seed"`
		PK   string `json:"pk"`
		ID   int    `json:"tcId"`
	} `json:"mldsa_keygen"`
	SigVer []struct {
		Alg       string `json:"alg"`
		PK        string `json:"pk"`
		Message   string `json:"message"`
		Context   string `json:"context"`
		Signature string `json:"signature"`
		Valid     bool   `json:"valid"`
		Reason    string `json:"reason"`
		ID        int    `json:"tcId"`
	} `json:"mldsa_sigver"`
}

func loadNIST(t *testing.T) nistFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "tests", "vectors", "nist_acvp_pq_subset.json"))
	if err != nil {
		t.Fatal(err)
	}
	var n nistFile
	if err := json.Unmarshal(raw, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNISTKeyGenerationFromSeed(t *testing.T) {
	n := loadNIST(t)
	if len(n.KeyGen) < 30 {
		t.Fatalf("only %d keygen vectors", len(n.KeyGen))
	}
	for _, v := range n.KeyGen {
		params, _ := Algorithm(v.Alg).params()
		sk, err := mldsa.NewPrivateKey(params, unhex(t, v.Seed))
		if err != nil {
			t.Fatal(err)
		}
		if got := sk.PublicKey().Bytes(); hexOf(got) != lower(v.PK) {
			t.Errorf("%s tc %d: public key differs from NIST", v.Alg, v.ID)
		}
	}
}

func TestNISTSignatureVerificationAcceptAndReject(t *testing.T) {
	n := loadNIST(t)
	ok, bad := 0, 0
	for _, v := range n.SigVer {
		got := VerifyMLDSA(Algorithm(v.Alg), unhex(t, v.PK), unhex(t, v.Message), unhex(t, v.Context), unhex(t, v.Signature))
		if got != v.Valid {
			t.Errorf("%s tc %d: got %v want %v (%s)", v.Alg, v.ID, got, v.Valid, v.Reason)
		}
		if v.Valid {
			ok++
		} else {
			bad++
		}
	}
	if ok < 9 || bad < 9 {
		t.Fatalf("both outcomes must be exercised (ok %d, bad %d)", ok, bad)
	}
}

func TestContextIsDomainSeparationAndOverlongContextIsRefused(t *testing.T) {
	k, _ := GenerateKeyPair(MLDSA65)
	sig, err := k.pq.Sign(nil, []byte("m"), &mldsa.Options{Context: "ocp-eal"})
	if err != nil {
		t.Fatal(err)
	}
	pk := k.Public().PostQuantum
	if !VerifyMLDSA(MLDSA65, pk, []byte("m"), []byte("ocp-eal"), sig) {
		t.Error("signature with its own context rejected")
	}
	if VerifyMLDSA(MLDSA65, pk, []byte("m"), nil, sig) || VerifyMLDSA(MLDSA65, pk, []byte("m"), []byte("other"), sig) {
		t.Error("a signature verified under a different context")
	}
	if VerifyMLDSA(MLDSA65, pk, []byte("m"), make([]byte, 256), sig) {
		t.Error("over-long context accepted")
	}
}

func TestDeterministicSigningIsRepeatableAndHedgedIsNot(t *testing.T) {
	k := mustKey(t, 70, 71, MLDSA65)
	a, _ := k.pq.SignDeterministic([]byte("m"), nil)
	b, _ := k.pq.SignDeterministic([]byte("m"), nil)
	if string(a) != string(b) {
		t.Error("deterministic signing must repeat")
	}
	if !VerifyMLDSA(MLDSA65, k.Public().PostQuantum, []byte("m"), nil, a) {
		t.Error("deterministic signature does not verify")
	}
	h1, _ := k.pq.Sign(nil, []byte("m"), nil)
	h2, _ := k.pq.Sign(nil, []byte("m"), nil)
	if string(h1) == string(h2) {
		t.Error("hedged signing must be randomised")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'F' {
			b[i] = c + 32
		}
	}
	return string(b)
}
