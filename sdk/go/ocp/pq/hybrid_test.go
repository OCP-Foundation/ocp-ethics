//go:build go1.27

package pq

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

type vectorCase struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Phase       int    `json:"phase"`
	MessageHex  string `json:"message_hex"`
	Signature   string `json:"signature"`
	Legacy      *bool  `json:"accept_legacy_ed25519"`
	PQOnly      bool   `json:"pq_only"`
	Expected    bool   `json:"expected"`
}

type vectorFile struct {
	Key struct {
		Classical string `json:"classical_public_key_hex"`
		PQ        string `json:"pq_public_key_hex"`
	} `json:"key"`
	Cases []vectorCase `json:"cases"`
}

func vectorPath(name string) string { return filepath.Join("..", "..", "..", "test-vectors", name) }

func loadVectors(t *testing.T, name string) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(vectorPath(name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return v
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func seedFrom(start int) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func mustKey(t testing.TB, edStart, pqStart int, alg Algorithm) *KeyPair {
	t.Helper()
	k, err := KeyPairFromSeeds(seedFrom(edStart), seedFrom(pqStart), alg)
	if err != nil {
		t.Fatalf("KeyPairFromSeeds: %v", err)
	}
	return k
}

func policyFor(t testing.TB, c vectorCase) Policy {
	t.Helper()
	ph, ok := FromSpecPhase(c.Phase)
	if !ok {
		t.Fatalf("bad phase %d", c.Phase)
	}
	return Policy{Phase: ph, AcceptLegacyEd25519: c.Legacy, PQOnly: c.PQOnly}
}

func runVectorFile(t *testing.T, name string, minCases int) {
	t.Helper()
	v := loadVectors(t, name)
	if len(v.Cases) < minCases {
		t.Fatalf("%s: only %d cases", name, len(v.Cases))
	}
	key := PublicKey{Classical: unhex(t, v.Key.Classical), PostQuantum: unhex(t, v.Key.PQ)}
	for _, c := range v.Cases {
		got := Verify(unhex(t, c.MessageHex), c.Signature, key, policyFor(t, c))
		if got != c.Expected {
			t.Errorf("%s: %s (%s): got %v, want %v", name, c.ID, c.Description, got, c.Expected)
		}
	}
}

// ---------------------------------------------------------------------------------------------
// cross-language conformance
// ---------------------------------------------------------------------------------------------

func TestPythonSignedVectors(t *testing.T) { runVectorFile(t, "hybrid_signature_vectors.json", 30) }
func TestTypeScriptSignedVectors(t *testing.T) {
	runVectorFile(t, "hybrid_signature_vectors_typescript.json", 8)
}
func TestRustSignedVectors(t *testing.T) { runVectorFile(t, "hybrid_signature_vectors_rust.json", 8) }

func TestSameSeedsGiveTheSamePublicKeysAsOtherLanguages(t *testing.T) {
	for _, c := range []struct {
		file         string
		edSeed, pqSd int
	}{
		{"hybrid_signature_vectors.json", 0, 32},               // Python
		{"hybrid_signature_vectors_typescript.json", 128, 160}, // TypeScript
		{"hybrid_signature_vectors_rust.json", 192, 224},       // Rust
	} {
		v := loadVectors(t, c.file)
		k := mustKey(t, c.edSeed, c.pqSd, MLDSA65)
		pub := k.Public()
		if hex.EncodeToString(pub.Classical) != v.Key.Classical {
			t.Errorf("%s: Ed25519 public key differs from the other language", c.file)
		}
		if hex.EncodeToString(pub.PostQuantum) != v.Key.PQ {
			t.Errorf("%s: ML-DSA public key differs from the other language", c.file)
		}
	}
}

// ---------------------------------------------------------------------------------------------
// signing and verification behaviour
// ---------------------------------------------------------------------------------------------

func TestRoundTripEveryPhaseAndLevel(t *testing.T) {
	msg := []byte("entry bytes")
	for _, alg := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		k, err := GenerateKeyPair(alg)
		if err != nil {
			t.Fatal(err)
		}
		pub := k.Public()
		if len(pub.PostQuantum) != alg.PublicKeySize() {
			t.Fatalf("%s: public key is %d bytes", alg, len(pub.PostQuantum))
		}
		sig, err := Sign(msg, k, PhaseHybrid)
		if err != nil {
			t.Fatal(err)
		}
		d, ok := Decode(sig)
		if !ok || len(d.PostQuantumSignature) != alg.SignatureSize() || len(d.ClassicalSignature) != 64 {
			t.Fatalf("%s: unexpected decoded sizes", alg)
		}
		for _, ph := range []Phase{PhaseClassical, PhaseHybrid, PhasePQRequired, PhaseStrict} {
			if !Verify(msg, sig, pub, Policy{Phase: ph, Algorithm: alg}) {
				t.Errorf("%s phase %d rejected a valid signature", alg, ph.SpecPhase())
			}
		}
		other := MLDSA65
		if alg == MLDSA65 {
			other = MLDSA44
		}
		if Verify(msg, sig, pub, Policy{Algorithm: other}) {
			t.Errorf("%s accepted as %s", alg, other)
		}
	}
}

func TestZeroValuePolicyIsHybridNotClassical(t *testing.T) {
	k := mustKey(t, 1, 2, MLDSA65)
	sig, _ := Sign([]byte("m"), k, PhaseHybrid)
	var p Policy
	if p.Phase != PhaseHybrid || p.Phase.SpecPhase() != 1 {
		t.Fatalf("zero Policy must be phase 1, got %d", p.Phase.SpecPhase())
	}
	d, _ := Decode(sig)
	d.PostQuantumSignature = nil // strip the PQ half
	stripped := rebuild(t, sig, map[string]interface{}{"postQuantumSignature": ""})
	if Verify([]byte("m"), stripped, k.Public(), p) {
		t.Fatal("zero-value policy accepted a classical-only signature")
	}
	if Verify([]byte("m"), stripped, k.Public(), Policy{Phase: PhaseClassical}) != true {
		t.Fatal("explicit classical policy should accept the Ed25519 half")
	}
	for in, want := range map[int]Phase{0: PhaseClassical, 1: PhaseHybrid, 2: PhasePQRequired, 3: PhaseStrict} {
		got, ok := FromSpecPhase(in)
		if !ok || got != want || got.SpecPhase() != in {
			t.Errorf("FromSpecPhase(%d) = %v,%v", in, got, ok)
		}
	}
	if _, ok := FromSpecPhase(7); ok {
		t.Error("phase 7 must be invalid")
	}
}

// rebuild returns sig with some JSON members replaced (nil value deletes the member).
func rebuild(t testing.TB, sig string, over map[string]interface{}) string {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(sig), &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range over {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func flipField(t testing.TB, sig, field string, at int) string {
	t.Helper()
	d, ok := Decode(sig)
	if !ok {
		t.Fatal("decode")
	}
	raw := d.ClassicalSignature
	if field == "postQuantumSignature" {
		raw = d.PostQuantumSignature
	}
	raw[at] ^= 1
	return rebuild(t, sig, map[string]interface{}{field: b64u.EncodeToString(raw)})
}

func TestWireFormatMatchesOtherLanguages(t *testing.T) {
	k := mustKey(t, 3, 4, MLDSA65)
	sig, err := Sign([]byte("m"), k, PhaseHybrid)
	if err != nil {
		t.Fatal(err)
	}
	order := []string{`"classicalAlgorithm":"Ed25519"`, `"classicalSignature":"`, `"postQuantumAlgorithm":"ML-DSA-65"`,
		`"postQuantumSignature":"`, `"signedAt":"`, `"transitionMode":"hybrid"`, `"type":"OcpHybridSignature2026"`}
	last := -1
	for _, frag := range order {
		i := strings.Index(sig, frag)
		if i <= last {
			t.Fatalf("members not in sorted order around %s in %.120s", frag, sig)
		}
		last = i
	}
	if strings.ContainsAny(sig, "= \n") || len(sig) > 5000 || !strings.HasPrefix(sig, "{") || !strings.HasSuffix(sig, "}") {
		t.Fatalf("not compact unpadded JSON: %.120s", sig)
	}
	p3, _ := Sign([]byte("m"), k, PhaseStrict)
	if !strings.Contains(p3, `"transitionMode":"strict"`) {
		t.Fatal("phase 3 must label strict")
	}
}

func TestTamperingStrippingAndWrongKeys(t *testing.T) {
	k := mustKey(t, 5, 6, MLDSA65)
	other, _ := GenerateKeyPair(MLDSA65)
	msg := []byte("entry bytes")
	sig, _ := Sign(msg, k, PhaseHybrid)
	pub := k.Public()
	if !Verify(msg, sig, pub, Policy{}) {
		t.Fatal("valid signature rejected")
	}
	if Verify([]byte("entry byteZ"), sig, pub, Policy{}) {
		t.Error("accepted a different message")
	}
	if Verify(msg, sig, other.Public(), Policy{}) {
		t.Error("accepted under a different key")
	}
	if Verify(msg, flipField(t, sig, "postQuantumSignature", 10), pub, Policy{}) {
		t.Error("accepted a flipped ML-DSA bit")
	}
	if Verify(msg, flipField(t, sig, "classicalSignature", 3), pub, Policy{}) {
		t.Error("accepted a flipped Ed25519 bit")
	}
	stripped := rebuild(t, sig, map[string]interface{}{"postQuantumSignature": ""})
	if Verify(msg, stripped, pub, Policy{Phase: PhaseHybrid}) || Verify(msg, stripped, pub, Policy{Phase: PhasePQRequired}) ||
		Verify(msg, stripped, pub, Policy{Phase: PhaseStrict}) {
		t.Error("accepted a signature with its PQ half stripped")
	}
	if !Verify(msg, stripped, pub, Policy{Phase: PhasePQRequired, AcceptClassicalOnly: true}) {
		t.Error("explicit classical-only opt-in (PQ absent) should be accepted in phase 2")
	}
	corrupt := flipField(t, sig, "postQuantumSignature", 5)
	if Verify(msg, corrupt, pub, Policy{Phase: PhasePQRequired, AcceptClassicalOnly: true}) {
		t.Error("a present-but-corrupt PQ half must never fall back to classical-only")
	}
	noClassical := rebuild(t, sig, map[string]interface{}{"classicalSignature": ""})
	if Verify(msg, noClassical, pub, Policy{Phase: PhaseStrict}) {
		t.Error("phase 3 requires both halves")
	}
	if !Verify(msg, noClassical, pub, Policy{Phase: PhaseStrict, PQOnly: true}) {
		t.Error("explicit PQOnly opt-in should accept a valid PQ half alone")
	}
	if Verify(msg, stripped, pub, Policy{Phase: PhaseStrict, PQOnly: true}) {
		t.Error("PQOnly must never rescue a missing PQ half")
	}
	if Verify(msg, noClassical, pub, Policy{Phase: PhaseHybrid}) {
		t.Error("phase 1 needs both halves")
	}
}

func TestLegacyEd25519FollowsThePhasePolicy(t *testing.T) {
	k := mustKey(t, 10, 20, MLDSA65)
	legacy := hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seedFrom(10)), []byte("data")))
	if !IsLegacy(legacy) || IsLegacy(legacy[:126]) || IsLegacy(strings.Repeat("zz", 64)) {
		t.Fatal("IsLegacy misclassifies")
	}
	for ph, want := range map[Phase]bool{PhaseClassical: true, PhaseHybrid: true, PhasePQRequired: true, PhaseStrict: false} {
		if got := Verify([]byte("data"), legacy, k.Public(), Policy{Phase: ph}); got != want {
			t.Errorf("phase %d: got %v want %v", ph.SpecPhase(), got, want)
		}
	}
	no, yes := false, true
	if Verify([]byte("data"), legacy, k.Public(), Policy{AcceptLegacyEd25519: &no}) {
		t.Error("legacy forced off was accepted")
	}
	if !Verify([]byte("data"), legacy, k.Public(), Policy{Phase: PhaseStrict, AcceptLegacyEd25519: &yes}) {
		t.Error("legacy forced on was rejected")
	}
	if Verify([]byte("other"), legacy, k.Public(), Policy{}) {
		t.Error("legacy signature accepted for a different message")
	}
}

func TestBase64urlFieldsAreStrict(t *testing.T) {
	wrap := func(c interface{}) string {
		b, _ := json.Marshal(map[string]interface{}{"type": HybridType, "classicalAlgorithm": "Ed25519",
			"postQuantumAlgorithm": "ML-DSA-65", "classicalSignature": c, "postQuantumSignature": ""})
		return string(b)
	}
	for _, good := range []string{"AAAA", "AAA", ""} {
		if _, ok := Decode(wrap(good)); !ok {
			t.Errorf("canonical %q rejected", good)
		}
	}
	for _, bad := range []interface{}{"AAAA=", "AA+/", "AAAAA", "AAB", " AAAA", "AA AA", "é", "AAA=", "AA\nAA", "AA\rAA", nil, 7, true, []string{}, map[string]string{}} {
		if _, ok := Decode(wrap(bad)); ok {
			t.Errorf("accepted %#v", bad)
		}
	}
	// absent member = empty; present non-string (including null) = invalid
	var m map[string]interface{}
	_ = json.Unmarshal([]byte(wrap("AAAA")), &m)
	delete(m, "classicalSignature")
	b, _ := json.Marshal(m)
	d, ok := Decode(string(b))
	if !ok || len(d.ClassicalSignature) != 0 {
		t.Error("absent member must decode as empty")
	}
}

func TestMalformedInputIsRejectedWithoutPanicking(t *testing.T) {
	k := mustKey(t, 7, 8, MLDSA65)
	sig, _ := Sign([]byte("m"), k, PhaseHybrid)
	big := "{" + strings.Repeat("a", 70000)
	bigValid := fmt.Sprintf(`{"type":%q,"x":%q}`, HybridType, strings.Repeat("a", 70000))
	for _, bad := range []string{"", "{", "[]", "{}", "null", "x", "ab", big, bigValid, `{"type":"x"}`, "\x00",
		`{"type":"OcpHybridSignature2026"}`, `{"type":"OcpHybridSignature2026"} trailing`, " " + sig,
		rebuild(t, sig, map[string]interface{}{"type": "Other"}),
		rebuild(t, sig, map[string]interface{}{"classicalAlgorithm": "Ed448"}),
		rebuild(t, sig, map[string]interface{}{"postQuantumAlgorithm": "ML-DSA-44"})} {
		if Verify([]byte("m"), bad, k.Public(), Policy{}) {
			t.Errorf("accepted %.40q", bad)
		}
	}
	broken := PublicKey{Classical: []byte{1, 2, 3}, PostQuantum: []byte{1}}
	if Verify([]byte("m"), sig, broken, Policy{}) || Verify([]byte("m"), strings.Repeat("ab", 64), broken, Policy{}) {
		t.Error("accepted under malformed keys")
	}
	if Verify([]byte("m"), sig, k.Public(), Policy{Algorithm: "ML-DSA-999"}) {
		t.Error("accepted an unknown algorithm")
	}
	if Verify([]byte("m"), sig, k.Public(), Policy{Phase: Phase(99)}) {
		t.Error("accepted under an invalid phase")
	}
	if _, err := KeyPairFromSeeds(make([]byte, 31), seedFrom(0), MLDSA65); err == nil {
		t.Error("31-byte seed accepted")
	}
	if _, err := KeyPairFromSeeds(seedFrom(0), seedFrom(0), "nope"); err == nil {
		t.Error("unknown algorithm accepted")
	}
	if _, err := Sign([]byte("m"), nil, PhaseHybrid); err == nil {
		t.Error("nil key signed")
	}
}

func TestSeededFuzzNeverPanicsAndNeverForges(t *testing.T) {
	k := mustKey(t, 11, 12, MLDSA65)
	msg := []byte("fuzz message")
	sig, _ := Sign(msg, k, PhaseHybrid)
	orig, _ := Decode(sig)
	rng := rand.New(rand.NewSource(0x9E3779B9))
	alphabet := []rune("0123456789abcdef{}[]\":,\\ \x00 zZ")
	accepted := 0
	for n := 0; n < 600; n++ {
		chars := []rune(sig)
		for j := 0; j < 1+rng.Intn(4); j++ {
			i := rng.Intn(len(chars) + 1)
			switch rng.Intn(5) {
			case 0:
				if i < len(chars) {
					chars[i] = alphabet[rng.Intn(len(alphabet))]
				}
			case 1:
				chars = append(chars[:i], append([]rune{alphabet[rng.Intn(len(alphabet))]}, chars[i:]...)...)
			case 2:
				if i < len(chars) {
					chars = append(chars[:i], chars[i+1:]...)
				}
			case 3:
				chars = chars[:i]
			default:
				end := i + 50
				if end > len(chars) {
					end = len(chars)
				}
				if i < len(chars) {
					chars = append(chars, chars[i:end]...)
				}
			}
		}
		m := string(chars)
		if Verify(msg, m, k.Public(), Policy{}) {
			accepted++
			d, ok := Decode(m)
			if !ok || string(d.ClassicalSignature) != string(orig.ClassicalSignature) ||
				string(d.PostQuantumSignature) != string(orig.PostQuantumSignature) {
				t.Fatalf("accepted a signature that decodes differently: %.60q", m)
			}
		}
	}
	if accepted >= 30 {
		t.Errorf("accepted %d mutated signatures", accepted)
	}
	for n := 0; n < 500; n++ {
		b := make([]rune, rng.Intn(300))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		if Verify(msg, string(b), k.Public(), Policy{}) {
			t.Fatalf("accepted junk %.40q", string(b))
		}
	}
}

func TestSecretsAreNeverPrinted(t *testing.T) {
	k := mustKey(t, 40, 41, MLDSA65)
	secrets := []string{hex.EncodeToString(seedFrom(40)), hex.EncodeToString(seedFrom(41))}
	forms := []string{
		fmt.Sprintf("%v", k), fmt.Sprintf("%+v", k), fmt.Sprintf("%#v", k), fmt.Sprintf("%s", k),
		fmt.Sprintf("%v", *k), fmt.Sprintf("%+v", *k), fmt.Sprintf("%#v", *k), fmt.Sprint(k), fmt.Sprint(*k),
		fmt.Sprintf("%x", k), fmt.Sprintf("%v", NewSigner(k, PhaseHybrid)),
	}
	for _, f := range forms {
		plain := f
		if raw, err := hex.DecodeString(f); err == nil { // %x prints the hex of the (redacted) string
			plain = string(raw)
		}
		if !strings.Contains(plain, "redacted") && !strings.Contains(plain, "pq.") {
			t.Errorf("unexpected form %q", f)
		}
		for _, s := range secrets {
			if strings.Contains(strings.ToLower(f), s) {
				t.Errorf("secret seed leaked in %q", f)
			}
		}
	}
	// the public half must not alias the private key's memory
	p := k.Public()
	p.Classical[0] ^= 0xff
	if k.Public().Classical[0] == p.Classical[0] {
		t.Error("Public() returned a slice aliasing internal state")
	}
}

func TestGeneratedKeysDifferAndDeriveDeterministically(t *testing.T) {
	a, _ := GenerateKeyPair(MLDSA65)
	b, _ := GenerateKeyPair(MLDSA65)
	if string(a.Public().PostQuantum) == string(b.Public().PostQuantum) {
		t.Error("two generated keys are identical")
	}
	x, y := mustKey(t, 9, 9, MLDSA65), mustKey(t, 9, 9, MLDSA65)
	if string(x.Public().PostQuantum) != string(y.Public().PostQuantum) || string(x.Public().Classical) != string(y.Public().Classical) {
		t.Error("same seeds gave different keys")
	}
	s1, _ := Sign([]byte("m"), x, PhaseHybrid)
	s2, _ := Sign([]byte("m"), x, PhaseHybrid)
	d1, _ := Decode(s1)
	d2, _ := Decode(s2)
	if string(d1.PostQuantumSignature) == string(d2.PostQuantumSignature) {
		t.Error("hedged ML-DSA signing must be randomised")
	}
}

// TestGenerateGoVectors writes sdk/test-vectors/hybrid_signature_vectors_go.json: signatures PRODUCED by the Go
// SDK, which Python, TypeScript, Rust and the browser SDK verify. Run on demand:
//
//	OCP_WRITE_VECTORS=1 go test ./ocp/pq -run TestGenerateGoVectors
func TestGenerateGoVectors(t *testing.T) {
	if os.Getenv("OCP_WRITE_VECTORS") != "1" {
		t.Skip("set OCP_WRITE_VECTORS=1 to regenerate hybrid_signature_vectors_go.json")
	}
	k := mustKey(t, 20, 52, MLDSA65)
	msg := []byte("ocp hybrid signature vector produced by the Go SDK")
	good, err := Sign(msg, k, PhaseHybrid)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(id, desc, sig string, expected bool, phase int, m []byte) map[string]interface{} {
		return map[string]interface{}{"id": id, "description": desc, "phase": phase, "message_hex": hex.EncodeToString(m),
			"signature": sig, "accept_legacy_ed25519": nil, "expected": expected}
	}
	out := map[string]interface{}{
		"spec":           "Hybrid signatures PRODUCED BY the Go SDK (pq.Sign); verified by Python, TypeScript, Rust and the browser SDK.",
		"signature_type": HybridType,
		"producer":       "sdk/go/ocp/pq Sign",
		"key": map[string]string{"classical_public_key_hex": hex.EncodeToString(k.Public().Classical),
			"pq_public_key_hex": hex.EncodeToString(k.Public().PostQuantum)},
		"message_hex": hex.EncodeToString(msg),
		"cases": []map[string]interface{}{
			mk("go-valid-p1", "Go-signed, phase 1", good, true, 1, msg),
			mk("go-valid-p2", "Go-signed, phase 2", good, true, 2, msg),
			mk("go-valid-p3", "Go-signed, phase 3", good, true, 3, msg),
			mk("go-wrong-message", "valid signature over a different message", good, false, 1, append(append([]byte{}, msg...), 'x')),
			mk("go-pq-bitflip", "one bit flipped in the ML-DSA signature", flipField(t, good, "postQuantumSignature", 10), false, 1, msg),
			mk("go-classical-bitflip", "one bit flipped in the Ed25519 signature", flipField(t, good, "classicalSignature", 3), false, 1, msg),
			mk("go-pq-stripped-p1", "PQ half removed, phase 1 needs both", rebuild(t, good, map[string]interface{}{"postQuantumSignature": ""}), false, 1, msg),
			mk("go-pq-stripped-p3", "PQ half removed, phase 3", rebuild(t, good, map[string]interface{}{"postQuantumSignature": ""}), false, 3, msg),
		},
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorPath("hybrid_signature_vectors_go.json"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote hybrid_signature_vectors_go.json")
}

func TestGoSignedVectorsWhenPresent(t *testing.T) {
	if _, err := os.Stat(vectorPath("hybrid_signature_vectors_go.json")); err != nil {
		t.Skip("run TestGenerateGoVectors first")
	}
	runVectorFile(t, "hybrid_signature_vectors_go.json", 8)
	v := loadVectors(t, "hybrid_signature_vectors_go.json")
	k := mustKey(t, 20, 52, MLDSA65)
	if hex.EncodeToString(k.Public().Classical) != v.Key.Classical || hex.EncodeToString(k.Public().PostQuantum) != v.Key.PQ {
		t.Error("committed Go vector key does not match its seeds")
	}
}

// Test plan A9/A10/B1: DefaultPolicy is strict; the zero Policy keeps its historical value.
func TestDefaultPolicyIsStrictAndZeroValueUnchanged(t *testing.T) {
	if DefaultPolicy().Phase != PhaseStrict || DefaultPolicy().Phase.SpecPhase() != 3 {
		t.Fatalf("DefaultPolicy = %+v, want strict", DefaultPolicy())
	}
	if (Policy{}).Phase != PhaseHybrid || PhaseHybrid.SpecPhase() != 1 {
		t.Fatal("zero Policy must stay PhaseHybrid so enum values never shift")
	}
	k := mustKey(t, 10, 20, MLDSA65)
	legacy := hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seedFrom(10)), []byte("data")))
	if Verify([]byte("data"), legacy, k.Public(), DefaultPolicy()) {
		t.Error("legacy Ed25519-only accepted by DefaultPolicy")
	}
	good, err := Sign([]byte("data"), k, PhaseStrict)
	if err != nil || !Verify([]byte("data"), good, k.Public(), DefaultPolicy()) {
		t.Errorf("hybrid signature rejected by DefaultPolicy: %v", err)
	}
}

// Test plan B9/D1: DefaultPolicy gives the phase-3 verdict on every phase-3 vector.
func TestDefaultPolicyMatchesPhase3Vectors(t *testing.T) {
	n := 0
	for _, name := range []string{"hybrid_signature_vectors.json", "hybrid_signature_vectors_typescript.json"} {
		v := loadVectors(t, name)
		key := PublicKey{Classical: unhex(t, v.Key.Classical), PostQuantum: unhex(t, v.Key.PQ)}
		for _, c := range v.Cases {
			if c.Phase != 3 || c.Legacy != nil {
				continue
			}
			if got := Verify(unhex(t, c.MessageHex), c.Signature, key, func() Policy { p := DefaultPolicy(); p.PQOnly = c.PQOnly; return p }()); got != c.Expected {
				t.Errorf("%s: %s: got %v, want %v", name, c.ID, got, c.Expected)
			}
			n++
		}
	}
	if n < 8 {
		t.Fatalf("only %d phase-3 cases", n)
	}
}
