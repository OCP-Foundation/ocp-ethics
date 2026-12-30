//go:build go1.27

// Package pq implements hybrid Ed25519 + ML-DSA (FIPS 204) signatures for the OCP Go SDK: the Go side of
// the post-quantum migration.
//
// It uses only the standard library (crypto/mldsa needs Go 1.27, hence the build constraint; the main
// ocp package is unaffected and still builds on older toolchains). The wire format and verification policy
// match sdk/python/ocp/ethics/pq_signing.py, sdk/typescript/src/post-quantum.ts, sdk/rust/src/pq.rs and
// sdk/browser/src/post-quantum.ts, and are checked against sdk/test-vectors/hybrid_signature_vectors*.json.
//
// A signature string is compact JSON with sorted keys and strict unpadded base64url fields (type
// "OcpHybridSignature2026"), or a legacy bare-hex Ed25519 signature. Verification follows the migration
// phase and fails closed: malformed input returns false and never panics.
//
// SECURITY NOTE: neither this package nor Go's crypto/mldsa has been independently audited by this project.
// Key material lives in ordinary process memory; KeyPair never prints it.
package pq

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

// HybridType is the "type" member of a hybrid signature.
const HybridType = "OcpHybridSignature2026"

// MaxSignatureChars is the longest accepted signature string, in characters.
const MaxSignatureChars = 64 * 1024

const (
	ed25519SigBytes = ed25519.SignatureSize
	seedBytes       = 32
)

// Algorithm is the ML-DSA parameter set.
type Algorithm string

const (
	MLDSA44 Algorithm = "ML-DSA-44"
	MLDSA65 Algorithm = "ML-DSA-65"
	MLDSA87 Algorithm = "ML-DSA-87"
)

func (a Algorithm) params() (mldsa.Parameters, bool) {
	switch a {
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// PublicKeySize is the ML-DSA public key length in bytes (0 for an unknown algorithm).
func (a Algorithm) PublicKeySize() int {
	if p, ok := a.params(); ok {
		return p.PublicKeySize()
	}
	return 0
}

// SignatureSize is the ML-DSA signature length in bytes (0 for an unknown algorithm).
func (a Algorithm) SignatureSize() int {
	if p, ok := a.params(); ok {
		return p.SignatureSize()
	}
	return 0
}

// Phase is the migration phase, a VERIFIER policy (signers always sign both halves).
//
// The zero value is PhaseHybrid, the safe default, so an unset Policy never silently downgrades to
// classical-only. The numeric specification phases (0..3, see specs/CANONICAL.md) map as:
// PhaseClassical=0, PhaseHybrid=1, PhasePQRequired=2, PhaseStrict=3 (see SpecPhase / FromSpecPhase).
type Phase int

const (
	// PhaseHybrid (spec phase 1): both halves must verify. This is the zero value.
	PhaseHybrid Phase = iota
	// PhasePQRequired (spec phase 2): the ML-DSA half must verify.
	PhasePQRequired
	// PhaseStrict (spec phase 3): BOTH halves must verify and legacy Ed25519-only signatures are rejected.
	// ML-DSA alone is accepted only with the explicit Policy.PQOnly opt-in.
	PhaseStrict
	// PhaseClassical (spec phase 0): the Ed25519 half only. Never the default; choose it explicitly.
	PhaseClassical
)

// SpecPhase returns the phase number used in the specification and the other SDKs.
func (p Phase) SpecPhase() int {
	switch p {
	case PhaseClassical:
		return 0
	case PhaseHybrid:
		return 1
	case PhasePQRequired:
		return 2
	case PhaseStrict:
		return 3
	}
	return -1
}

// FromSpecPhase converts a specification phase number (0..3) to a Phase.
func FromSpecPhase(n int) (Phase, bool) {
	switch n {
	case 0:
		return PhaseClassical, true
	case 1:
		return PhaseHybrid, true
	case 2:
		return PhasePQRequired, true
	case 3:
		return PhaseStrict, true
	}
	return 0, false
}

// Policy is what a verifier accepts. The zero value is hybrid (phase 1), ML-DSA-65; prefer DefaultPolicy().
type Policy struct {
	Phase Phase
	// Algorithm is the ML-DSA parameter set expected; empty means ML-DSA-65.
	Algorithm Algorithm
	// AcceptClassicalOnly (phase 2 only) accepts a classical-only signature that carries NO PQ signature.
	AcceptClassicalOnly bool
	// AcceptLegacyEd25519 forces legacy bare-hex Ed25519 acceptance on or off; nil means "only while the
	// phase is below strict".
	AcceptLegacyEd25519 *bool
	// PQOnly (phase 3 only) is an explicit opt-in: the ML-DSA half alone is enough and the Ed25519 half is
	// not checked. Default false. With it on, a break of ML-DSA alone lets forged signatures verify.
	PQOnly bool
}

// DefaultPolicy is the strict policy to use unless you have a reason not to: phase 3 (PhaseStrict),
// ML-DSA-65, legacy Ed25519-only signatures rejected. The zero Policy{} is still PhaseHybrid so the
// numeric values of the Phase constants never shift; call DefaultPolicy() explicitly instead of
// relying on the zero value. Choosing a lower phase is an explicit downgrade.
func DefaultPolicy() Policy { return Policy{Phase: PhaseStrict} }

func (p Policy) algorithm() Algorithm {
	if p.Algorithm == "" {
		return MLDSA65
	}
	return p.Algorithm
}

// PublicKey is the public half of a hybrid key (safe to share).
type PublicKey struct {
	// Classical is the raw 32-byte Ed25519 public key.
	Classical []byte
	// PostQuantum is the raw ML-DSA public key (1952 bytes for ML-DSA-65).
	PostQuantum []byte
}

// KeyPair holds SECRET key material. It never prints it (String and GoString are redacted).
type KeyPair struct {
	ed  ed25519.PrivateKey
	pq  *mldsa.PrivateKey
	alg Algorithm
	pub PublicKey
}

// KeyPairFromSeeds deterministically derives a key pair from two 32-byte seeds (the same seeds give the
// same public keys as the Python, TypeScript, Rust and browser SDKs).
func KeyPairFromSeeds(classicalSeed, pqSeed []byte, alg Algorithm) (*KeyPair, error) {
	params, ok := alg.params()
	if !ok {
		return nil, fmt.Errorf("pq: unsupported algorithm %q", alg)
	}
	if len(classicalSeed) != seedBytes || len(pqSeed) != seedBytes {
		return nil, errors.New("pq: both seeds must be exactly 32 bytes")
	}
	ed := ed25519.NewKeyFromSeed(classicalSeed)
	sk, err := mldsa.NewPrivateKey(params, pqSeed)
	if err != nil {
		return nil, fmt.Errorf("pq: ML-DSA key derivation failed: %w", err)
	}
	return &KeyPair{
		ed:  ed,
		pq:  sk,
		alg: alg,
		pub: PublicKey{
			Classical:   append([]byte(nil), ed.Public().(ed25519.PublicKey)...),
			PostQuantum: sk.PublicKey().Bytes(),
		},
	}, nil
}

// GenerateKeyPair creates a fresh key pair from the system CSPRNG.
func GenerateKeyPair(alg Algorithm) (*KeyPair, error) {
	c := make([]byte, seedBytes)
	p := make([]byte, seedBytes)
	if _, err := rand.Read(c); err != nil {
		return nil, err
	}
	if _, err := rand.Read(p); err != nil {
		return nil, err
	}
	return KeyPairFromSeeds(c, p, alg)
}

// Public returns the public half only.
func (k *KeyPair) Public() PublicKey {
	return PublicKey{
		Classical:   append([]byte(nil), k.pub.Classical...),
		PostQuantum: append([]byte(nil), k.pub.PostQuantum...),
	}
}

// Algorithm returns the ML-DSA parameter set.
func (k *KeyPair) Algorithm() Algorithm { return k.alg }

// String redacts all secret material.
func (k KeyPair) String() string { return "pq.KeyPair{" + string(k.alg) + ", secret: <redacted>}" }

// GoString redacts all secret material (used by %#v).
func (k KeyPair) GoString() string { return k.String() }

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

// b64u is strict unpadded base64url: rejects padding, other alphabets and non-canonical trailing bits.
var b64u = base64.RawURLEncoding.Strict()

// decodeB64u additionally re-encodes and compares, because Go's decoder silently skips CR and LF, so
// each byte string must have exactly one accepted encoding.
func decodeB64u(s string) ([]byte, bool) {
	raw, err := b64u.DecodeString(s)
	if err != nil || b64u.EncodeToString(raw) != s {
		return nil, false
	}
	return raw, true
}

// Decoded is a parsed (not yet verified) hybrid signature.
type Decoded struct {
	ClassicalAlgorithm   string
	PostQuantumAlgorithm string
	ClassicalSignature   []byte
	PostQuantumSignature []byte
}

// Decode parses a hybrid signature string; ok is false if it is not a well-formed hybrid signature.
//
// A missing signature member means "absent" (empty); a present member that is not a string (including
// JSON null) makes the signature invalid.
func Decode(value string) (d *Decoded, ok bool) {
	if len(value) == 0 || value[0] != '{' || utf8.RuneCountInString(value) > MaxSignatureChars {
		return nil, false
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(value), &obj); err != nil || obj == nil {
		return nil, false
	}
	if t, _ := obj["type"].(string); t != HybridType {
		return nil, false
	}
	ca, ok1 := obj["classicalAlgorithm"].(string)
	pa, ok2 := obj["postQuantumAlgorithm"].(string)
	if !ok1 || !ok2 {
		return nil, false
	}
	field := func(name string) ([]byte, bool) {
		v, present := obj[name]
		if !present {
			return []byte{}, true
		}
		s, isString := v.(string)
		if !isString {
			return nil, false
		}
		return decodeB64u(s)
	}
	cs, okc := field("classicalSignature")
	ps, okp := field("postQuantumSignature")
	if !okc || !okp {
		return nil, false
	}
	return &Decoded{ca, pa, cs, ps}, true
}

// IsLegacy reports whether value looks like a legacy signature: a bare-hex 64-byte Ed25519 signature.
func IsLegacy(value string) bool {
	if len(value) != 2*ed25519SigBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------------

// weakEd25519Keys lists every Ed25519 public-key encoding of a SMALL-ORDER point (the 8-torsion subgroup plus
// non-canonical aliases), computed by sdk/test-vectors/generate_ed25519_weak_keys.py. Go's crypto/ed25519
// accepts a trivial forgery under such a key, so they are refused explicitly. weak_keys_test.go checks this
// list against the shared vector file so the two cannot drift apart.
var weakEd25519Keys = func() map[string]struct{} {
	hexes := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000080",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}
	m := make(map[string]struct{}, len(hexes))
	for _, h := range hexes {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			panic("pq: bad weak-key table")
		}
		m[string(raw)] = struct{}{}
	}
	return m
}()

// IsWeakEd25519Key reports whether pub must never be trusted: wrong length, a small-order point, or a
// non-canonical encoding (y >= p = 2^255-19).
func IsWeakEd25519Key(pub []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return true
	}
	if _, bad := weakEd25519Keys[string(pub)]; bad {
		return true
	}
	// y >= p: bytes 1..30 all 0xff, byte 31 (sign bit cleared) == 0x7f and byte 0 >= 0xed.
	if pub[31]&0x7f != 0x7f || pub[0] < 0xed {
		return false
	}
	for _, b := range pub[1:31] {
		if b != 0xff {
			return false
		}
	}
	return true
}

func edVerify(pub, message, sig []byte) bool {
	if len(sig) != ed25519SigBytes || IsWeakEd25519Key(pub) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), message, sig)
}

// VerifyMLDSA verifies one ML-DSA signature with an explicit FIPS 204 context string (empty for OCP
// signatures). It returns false for any malformed input.
func VerifyMLDSA(alg Algorithm, public, message, context, signature []byte) bool {
	params, ok := alg.params()
	if !ok || len(signature) == 0 || len(context) > 255 ||
		len(public) != params.PublicKeySize() || len(signature) != params.SignatureSize() {
		return false
	}
	pk, err := mldsa.NewPublicKey(params, public)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, signature, &mldsa.Options{Context: string(context)}) == nil
}

// Verify checks a signature string over message under key and policy. It never panics.
func Verify(message []byte, signature string, key PublicKey, policy Policy) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	alg := policy.algorithm()
	d, isHybrid := Decode(signature)
	if !isHybrid {
		allow := policy.Phase != PhaseStrict
		if policy.AcceptLegacyEd25519 != nil {
			allow = *policy.AcceptLegacyEd25519
		}
		if !allow || !IsLegacy(signature) {
			return false
		}
		raw, err := hex.DecodeString(signature)
		return err == nil && edVerify(key.Classical, message, raw)
	}
	if d.PostQuantumAlgorithm != string(alg) || d.ClassicalAlgorithm != "Ed25519" {
		return false
	}
	pqOK := len(d.PostQuantumSignature) > 0 && VerifyMLDSA(alg, key.PostQuantum, message, nil, d.PostQuantumSignature)
	cOK := len(d.ClassicalSignature) > 0 && edVerify(key.Classical, message, d.ClassicalSignature)
	switch policy.Phase {
	case PhaseStrict:
		return pqOK && (cOK || policy.PQOnly)
	case PhasePQRequired:
		return pqOK || (policy.AcceptClassicalOnly && cOK && len(d.PostQuantumSignature) == 0)
	case PhaseHybrid:
		return pqOK && cOK
	case PhaseClassical:
		return cOK
	}
	return false
}

// ---------------------------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------------------------

// Sign signs message with both algorithms (hedged, randomised ML-DSA with an empty context) and returns the
// wire string: compact JSON with sorted keys. The phase only sets the informational "transitionMode".
func Sign(message []byte, key *KeyPair, phase Phase) (string, error) {
	if key == nil || key.pq == nil {
		return "", errors.New("pq: nil key pair")
	}
	classical := ed25519.Sign(key.ed, message)
	postQuantum, err := key.pq.Sign(nil, message, nil)
	if err != nil {
		return "", fmt.Errorf("pq: ML-DSA signing failed: %w", err)
	}
	mode := "hybrid"
	if phase == PhaseStrict {
		mode = "strict"
	}
	// encoding/json writes map keys in sorted order, matching Python's sort_keys=True.
	out, err := json.Marshal(map[string]string{
		"classicalAlgorithm":   "Ed25519",
		"classicalSignature":   b64u.EncodeToString(classical),
		"postQuantumAlgorithm": string(key.alg),
		"postQuantumSignature": b64u.EncodeToString(postQuantum),
		"signedAt":             time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"transitionMode":       mode,
		"type":                 HybridType,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}
