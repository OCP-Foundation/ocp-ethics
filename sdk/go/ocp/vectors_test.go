package ocp

// Conformance tests that replay the shared cross-language vector files:
//
//	sdk/test-vectors/tag_normalization_vectors.json (specs/CANONICAL.md section 8)
//	sdk/test-vectors/approval_vectors.json          (specs/CANONICAL.md section 9)
//
// The vectors are decoded with encoding/json using UseNumber so that integers
// stay integers (a plain float64 would be rejected by the canonical JSON rules).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readVectorFile(t *testing.T, name string, out interface{}) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", name))
	if err != nil {
		t.Fatalf("read vector file %s: %v", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		t.Fatalf("decode vector file %s: %v", name, err)
	}
}

// ---------------------------------------------------------------------------
// Tag normalisation vectors
// ---------------------------------------------------------------------------

type tagVectors struct {
	StripSet []int `json:"strip_set_codepoints"`
	Vectors  []struct {
		Input      string `json:"input"`
		Normalized string `json:"normalized"`
	} `json:"vectors"`
	NonStringEmpty bool `json:"non_string_inputs_normalize_to_empty"`
	ListVectors    []struct {
		Input      []interface{} `json:"input"`
		Normalized []string      `json:"normalized"`
	} `json:"tag_list_vectors"`
}

func TestTagNormalizationVectors(t *testing.T) {
	var v tagVectors
	readVectorFile(t, "tag_normalization_vectors.json", &v)
	if len(v.Vectors) == 0 {
		t.Fatal("no tag normalisation vectors loaded")
	}

	// The strip set in the vector file is exactly tagTrimCutset.
	var want []rune
	for _, cp := range v.StripSet {
		want = append(want, rune(cp))
	}
	if len(want) != len(tagTrimCutset) {
		t.Fatalf("strip set size %d, tagTrimCutset has %d", len(want), len(tagTrimCutset))
	}
	for _, r := range want {
		if !strings.ContainsRune(tagTrimCutset, r) {
			t.Fatalf("strip set code point U+%04X missing from tagTrimCutset", r)
		}
	}

	for _, c := range v.Vectors {
		if got := NormalizeTag(c.Input); got != c.Normalized {
			t.Errorf("NormalizeTag(%+q) = %+q, want %+q", c.Input, got, c.Normalized)
		}
	}
	if v.NonStringEmpty {
		for _, x := range []interface{}{nil, 42, 1.5, true, []interface{}{"a"}, map[string]interface{}{}} {
			if got := normAny(x); got != "" {
				t.Errorf("normAny(%v) = %q, want empty", x, got)
			}
		}
	}
	for _, c := range v.ListVectors {
		got := NormalizeTags(c.Input)
		if !equalStrings(got, c.Normalized) {
			t.Errorf("NormalizeTags(%+q) = %+q, want %+q", c.Input, got, c.Normalized)
		}
	}
}

// TestPyLowerMatchesPythonStrLower pins the two places where strings.ToLower
// differs from Python's str.lower() (U+0130 and final sigma). Expected values
// are what Python 3 str.lower() returns.
func TestPyLowerMatchesPythonStrLower(t *testing.T) {
	cases := []struct{ in, want string }{
		{"İstanbul", "i̇stanbul"}, // U+0130 -> "i" + U+0307 (Go simple mapping: "i")
		{"İ", "i̇"},
		{"ΑΣ", "ας"},                 // AS at end of word: final sigma
		{"Σ", "σ"},                             // lone sigma: not preceded by a cased letter
		{"ΑΣΑ", "ασα"},     // medial sigma
		{"ΣΑ", "σα"},                 // initial sigma
		{"Α.Σ", "α.ς"},               // '.' is case-ignorable: still final
		{"ΑΣ.Β", "ασ.β"},   // case-ignorable then cased letter: not final
		{"ΑΣ Β", "ας β"},   // space is not case-ignorable: final
		{"ΑΣΑΣ", "ασας"},
		{"K", "k"},                                  // Kelvin sign
		{"ßeta", "ßeta"},                       // sharp s unchanged
		{"CAFÉ", "café"},
	}
	for _, c := range cases {
		if got := pyLower(c.in); got != c.want {
			t.Errorf("pyLower(%+q) = %+q, want %+q", c.in, got, c.want)
		}
	}
	// Control characters U+001C..U+001F are NOT stripped (strings.TrimSpace would).
	for r := rune(0x1c); r <= 0x1f; r++ {
		s := string(r) + "x" + string(r)
		if got := NormalizeTag(s); got != s {
			t.Errorf("U+%04X must not be stripped: %+q", r, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Human approval vectors
// ---------------------------------------------------------------------------

type approvalVectors struct {
	Key struct {
		SeedHex      string `json:"seed_hex"`
		PublicKeyHex string `json:"public_key_hex"`
		ApproverID   string `json:"approver_id"`
	} `json:"key"`
	Message               map[string]interface{} `json:"message"`
	SenderAgentID         string                 `json:"sender_agent_id"`
	TaskHashInput         string                 `json:"task_hash_input_canonical_json"`
	TaskHash              string                 `json:"task_hash"`
	Approval              map[string]interface{} `json:"approval"`
	SigningBytesASCII     string                 `json:"signing_bytes_ascii"`
	SigningBytesHex       string                 `json:"signing_bytes_hex"`
	SignatureHex          string                 `json:"signature_hex"`
	ReplayKeyHex          string                 `json:"replay_key_hex"`
	ChangedPayloadHash    string                 `json:"changed_payload_task_hash"`
	RejectCases           []approvalRejectCase   `json:"reject_cases"`
}

type approvalRejectCase struct {
	Name           string                 `json:"name"`
	Approval       map[string]interface{} `json:"approval"`
	ReasonContains string                 `json:"reason_contains"`
}

func loadApprovalVectors(t *testing.T) *approvalVectors {
	t.Helper()
	var v approvalVectors
	readVectorFile(t, "approval_vectors.json", &v)
	if v.TaskHash == "" || len(v.RejectCases) == 0 {
		t.Fatal("approval vectors not loaded")
	}
	return &v
}

// vectorKey derives the fixed Ed25519 key (seed 00 01 .. 1f) and checks it
// against the published public key.
func vectorKey(t *testing.T, v *approvalVectors) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	seed, err := hex.DecodeString(v.Key.SeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("bad seed in vectors: %v", err)
	}
	for i, b := range seed {
		if int(b) != i {
			t.Fatalf("seed byte %d is %#x, want %#x", i, b, i)
		}
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != v.Key.PublicKeyHex {
		t.Fatalf("derived public key %x != vector %s", pub, v.Key.PublicKeyHex)
	}
	return priv, pub
}

// vectorMessage builds the full message for the vector task. approval may be nil.
func vectorMessage(v *approvalVectors, approval map[string]interface{}) map[string]interface{} {
	ethics := map[string]interface{}{}
	if approval != nil {
		ethics["human_approval"] = approval
	}
	return map[string]interface{}{
		"message_id":   v.Message["message_id"],
		"message_type": v.Message["message_type"],
		"sender":       map[string]interface{}{"agent_id": v.SenderAgentID},
		"payload":      v.Message["payload"],
		"metadata":     map[string]interface{}{"ethics": ethics},
	}
}

func vectorVerifier(v *approvalVectors, pub ed25519.PublicKey) ApprovalVerifier {
	return ApprovalVerifierFunc(func(data []byte, signature, approverID string) bool {
		if approverID != v.Key.ApproverID {
			return false
		}
		sig, err := hex.DecodeString(signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(pub, data, sig)
	})
}

// vectorEnv builds an EVL (standard mode) with the vector public key and a fixed clock.
func vectorEnv(t *testing.T, v *approvalVectors, pub ed25519.PublicKey, now time.Time, opts ...EVLOption) *testEnv {
	t.Helper()
	all := []EVLOption{
		WithApprovalVerifier(vectorVerifier(v, pub)),
		WithMode(ModeStandard()),
		WithClock(func() time.Time { return now }),
	}
	all = append(all, opts...)
	return newTestEnv(t, all...)
}

func vectorApprovedAt(t *testing.T, v *approvalVectors) time.Time {
	t.Helper()
	at, err := ParseTimestamp(v.Approval["approved_at"].(string))
	if err != nil {
		t.Fatalf("vector approved_at: %v", err)
	}
	return at
}

func TestApprovalVectorDerivedValues(t *testing.T) {
	v := loadApprovalVectors(t)
	priv, _ := vectorKey(t, v)
	msg := vectorMessage(v, v.Approval)

	// canonical JSON of the task document (null member "dropped" is removed,
	// ints stay ints, non-ASCII is escaped as lowercase \uXXXX / surrogate pairs)
	doc := map[string]interface{}{"message_type": v.Message["message_type"], "payload": v.Message["payload"]}
	canon, err := CanonicalJSON(doc)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if canon != v.TaskHashInput {
		t.Fatalf("task canonical JSON\n got %s\nwant %s", canon, v.TaskHashInput)
	}

	th, err := TaskHash(msg)
	if err != nil {
		t.Fatalf("TaskHash: %v", err)
	}
	if th != v.TaskHash {
		t.Fatalf("TaskHash = %s, want %s", th, v.TaskHash)
	}

	// signed bytes layout: exactly the four members, sorted, no whitespace
	sb, err := ApprovalSigningBytes(v.Approval)
	if err != nil {
		t.Fatalf("ApprovalSigningBytes: %v", err)
	}
	if string(sb) != v.SigningBytesASCII {
		t.Fatalf("signing bytes\n got %s\nwant %s", sb, v.SigningBytesASCII)
	}
	if hex.EncodeToString(sb) != v.SigningBytesHex {
		t.Fatalf("signing bytes hex\n got %x\nwant %s", sb, v.SigningBytesHex)
	}

	// Ed25519 is deterministic: signing the bytes must reproduce the vector signature.
	if got := hex.EncodeToString(ed25519.Sign(priv, sb)); got != v.SignatureHex {
		t.Fatalf("signature\n got %s\nwant %s", got, v.SignatureHex)
	}
	if v.Approval["signature"] != v.SignatureHex {
		t.Fatal("approval.signature != signature_hex in the vector file")
	}

	// method / scope / signature are not signed: changing them keeps the bytes.
	other := map[string]interface{}{}
	for k, val := range v.Approval {
		other[k] = val
	}
	other["method"], other["scope"], other["signature"] = "x", "y", "z"
	sb2, err := ApprovalSigningBytes(other)
	if err != nil || string(sb2) != string(sb) {
		t.Fatalf("method/scope/signature must not affect signing bytes: %v", err)
	}

	// changing the payload changes the hash to the published value
	changed := loadApprovalVectors(t)
	changed.Message["payload"].(map[string]interface{})["steps"] = json.Number("4")
	cth, err := TaskHash(vectorMessage(changed, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cth != v.ChangedPayloadHash || cth == v.TaskHash {
		t.Fatalf("changed payload hash %s, want %s", cth, v.ChangedPayloadHash)
	}
}

// vectorExpectedReplayKey returns replay_key_hex from the vector file
// (specs/CANONICAL.md section 9) and cross-checks it against lowercase hex
// SHA3-256 of the signing bytes. The member is required.
func vectorExpectedReplayKey(t *testing.T, v *approvalVectors) string {
	t.Helper()
	if v.ReplayKeyHex == "" {
		t.Fatal("approval_vectors.json is missing replay_key_hex")
	}
	if computed := sha3Hex([]byte(v.SigningBytesASCII)); computed != v.ReplayKeyHex {
		t.Fatalf("replay_key_hex = %s, want sha3-256(signing bytes) = %s", v.ReplayKeyHex, computed)
	}
	if got := approvalReplayKey([]byte(v.SigningBytesASCII)); got != v.ReplayKeyHex {
		t.Fatalf("approvalReplayKey = %s, want %s", got, v.ReplayKeyHex)
	}
	return v.ReplayKeyHex
}

func TestApprovalVectorAcceptAndReplay(t *testing.T) {
	v := loadApprovalVectors(t)
	_, pub := vectorKey(t, v)
	now := vectorApprovedAt(t, v).Add(30 * time.Second)
	env := vectorEnv(t, v, pub, now)

	res := env.evl.Validate(vectorMessage(v, v.Approval))
	if res.Status != "PASS" {
		t.Fatalf("vector approval must be accepted: %+v", res)
	}

	// recorded only after verification, with expiry = now + max age + 60 s
	key := vectorExpectedReplayKey(t, v)
	if _, bySig := env.evl.replay.entries[v.SignatureHex]; bySig {
		t.Fatal("replay cache must not be keyed on the raw signature string")
	}
	exp, ok := env.evl.replay.entries[key]
	if !ok {
		t.Fatal("verified approval must be recorded in the replay cache under the signing-bytes hash")
	}
	if want := now.Add(900*time.Second + 60*time.Second); !exp.Equal(want) {
		t.Fatalf("replay expiry %v, want now+max age+60s = %v", exp, want)
	}

	// second presentation of the same signature is a replay
	again := loadApprovalVectors(t)
	res = env.evl.Validate(vectorMessage(again, again.Approval))
	if res.Status != "REJECT" || res.Code != EVL008 || !strings.Contains(res.Reason, "already used (replay)") {
		t.Fatalf("replayed approval must be rejected: %+v", res)
	}

	// the approval does not authorise a different payload
	changed := loadApprovalVectors(t)
	changed.Message["payload"].(map[string]interface{})["steps"] = json.Number("4")
	res = env.evl.Validate(vectorMessage(changed, changed.Approval))
	if res.Status != "REJECT" || !strings.Contains(res.Reason, "different task") {
		t.Fatalf("approval must not transfer to a changed payload: %+v", res)
	}
}

func TestApprovalVectorRejectCases(t *testing.T) {
	base := loadApprovalVectors(t)
	_, pub := vectorKey(t, base)
	now := vectorApprovedAt(t, base).Add(30 * time.Second)
	for _, rc := range base.RejectCases {
		rc := rc
		t.Run(rc.Name, func(t *testing.T) {
			v := loadApprovalVectors(t)
			var approval map[string]interface{}
			for _, c := range v.RejectCases {
				if c.Name == rc.Name {
					approval = c.Approval
				}
			}
			env := vectorEnv(t, v, pub, now) // fresh replay cache per case
			res := env.evl.Validate(vectorMessage(v, approval))
			if res.Status != "REJECT" || res.Code != EVL008 {
				t.Fatalf("want REJECT EVL-008, got %+v", res)
			}
			if !strings.Contains(res.Reason, rc.ReasonContains) {
				t.Fatalf("reason %q does not contain %q", res.Reason, rc.ReasonContains)
			}
			if n := env.evl.replay.size(); n != 0 {
				t.Fatalf("a rejected approval must not be recorded, cache size %d", n)
			}
		})
	}
}

// TestApprovalVectorCheckOrder pins the order of the checks (first failure
// wins) from specs/CANONICAL.md section 9.
func TestApprovalVectorCheckOrder(t *testing.T) {
	base := loadApprovalVectors(t)
	_, pub := vectorKey(t, base)
	approvedAt := vectorApprovedAt(t, base)

	type mut func(a map[string]interface{})
	cases := []struct {
		name   string
		mutate mut
		offset time.Duration // clock = approved_at + offset
		want   string
	}{
		{"incomplete record before everything", func(a map[string]interface{}) {
			delete(a, "method")
			a["approver_id"] = base.SenderAgentID
			a["message_id"] = "other"
		}, 0, "record incomplete"},
		{"self approval before binding", func(a map[string]interface{}) {
			a["approver_id"] = base.SenderAgentID
			a["message_id"] = "other"
		}, 0, "must differ"},
		{"missing hash before message mismatch", func(a map[string]interface{}) {
			delete(a, "task_hash")
			a["message_id"] = "other"
		}, 0, "both message_id and task_hash"},
		{"message mismatch before task mismatch", func(a map[string]interface{}) {
			a["message_id"] = "other"
			a["task_hash"] = strings.Repeat("ab", 32)
		}, 0, "different message"},
		{"task mismatch before timestamp", func(a map[string]interface{}) {
			a["task_hash"] = strings.Repeat("ab", 32)
			a["approved_at"] = "garbage"
		}, 0, "different task"},
		{"timestamp parse before signature", func(a map[string]interface{}) {
			a["approved_at"] = "2026-11-05 12:00:00"
		}, 0, "not a valid timestamp"},
		{"expired before signature", func(a map[string]interface{}) {
			a["signature"] = "00"
		}, 901 * time.Second, "has expired"},
		{"future before signature", func(a map[string]interface{}) {
			a["signature"] = "00"
		}, -61 * time.Second, "in the future"},
		{"bad signature last", func(a map[string]interface{}) {
			a["signature"] = strings.Repeat("00", 64)
		}, 0, "signature invalid"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			v := loadApprovalVectors(t)
			a := v.Approval
			c.mutate(a)
			env := vectorEnv(t, v, pub, approvedAt.Add(c.offset))
			res := env.evl.Validate(vectorMessage(v, a))
			if res.Status != "REJECT" || res.Code != EVL008 || !strings.Contains(res.Reason, c.want) {
				t.Fatalf("want EVL-008 containing %q, got %+v", c.want, res)
			}
		})
	}

	// boundaries: age == max age and age == -60 s are still accepted
	for _, off := range []time.Duration{900 * time.Second, -60 * time.Second} {
		v := loadApprovalVectors(t)
		env := vectorEnv(t, v, pub, approvedAt.Add(off))
		if res := env.evl.Validate(vectorMessage(v, v.Approval)); res.Status != "PASS" {
			t.Fatalf("offset %v must be accepted: %+v", off, res)
		}
	}
}

func TestApprovalVectorFailedAttemptDoesNotPoisonCache(t *testing.T) {
	v := loadApprovalVectors(t)
	_, pub := vectorKey(t, v)
	now := vectorApprovedAt(t, v)
	env := vectorEnv(t, v, pub, now, WithApprovalReplayCacheSize(1))

	// many forged signatures with a full-size cache of 1: none may be recorded
	for i := 0; i < 3; i++ {
		bad := loadApprovalVectors(t)
		bad.Approval["signature"] = strings.Repeat("0", 127) + string(rune('1'+i))
		if res := env.evl.Validate(vectorMessage(bad, bad.Approval)); res.Status != "REJECT" {
			t.Fatalf("forged signature must be rejected: %+v", res)
		}
	}
	if n := env.evl.replay.size(); n != 0 {
		t.Fatalf("cache size %d after failed attempts, want 0", n)
	}
	good := loadApprovalVectors(t)
	if res := env.evl.Validate(vectorMessage(good, good.Approval)); res.Status != "PASS" {
		t.Fatalf("genuine approval must still pass: %+v", res)
	}
}

func TestApprovalReplayCacheExpiryBoundary(t *testing.T) {
	c := newApprovalReplayCache(1)
	t0 := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	exp := t0.Add(960 * time.Second)
	if c.consume("a", t0, exp) != replayNew {
		t.Fatal("first use must be new")
	}
	if !c.seen("a", exp.Add(-time.Nanosecond)) {
		t.Fatal("entry must be live just before expiry")
	}
	if c.consume("b", exp.Add(-time.Nanosecond), exp.Add(time.Hour)) != replayFull {
		t.Fatal("full cache of live entries must reject new approvals")
	}
	// expired exactly at expiry (Python purges entries with expiry <= now)
	if c.seen("a", exp) {
		t.Fatal("entry must be expired at now == expiry")
	}
	if c.consume("b", exp, exp.Add(time.Hour)) != replayNew {
		t.Fatal("slot must be free once the entry has expired")
	}
}

// ---------------------------------------------------------------------------
// Task hash: key set, null dropping, float rejection
// ---------------------------------------------------------------------------

func TestTaskHashKeySetAndNulls(t *testing.T) {
	msg := map[string]interface{}{
		"message_id":   "m1",
		"message_type": "task_request",
		"sender":       map[string]interface{}{"agent_id": "a"},
		"payload":      map[string]interface{}{"task": "x", "gone": nil},
		"metadata":     map[string]interface{}{"ethics": map[string]interface{}{"human_approval": map[string]interface{}{"a": "b"}}},
	}
	want := mustCanonicalHash(t, map[string]interface{}{
		"message_type": "task_request", "payload": map[string]interface{}{"task": "x"}})
	got, err := TaskHash(msg)
	if err != nil || got != want {
		t.Fatalf("TaskHash = %s (%v), want %s", got, err, want)
	}
	// Only message_type and payload are bound: other members are irrelevant.
	msg["message_id"] = "m2"
	msg["metadata"] = nil
	if got2, _ := TaskHash(msg); got2 != want {
		t.Fatal("message_id / metadata must not influence the task hash")
	}
	// A missing payload hashes as {}.
	noPayload := map[string]interface{}{"message_type": "task_request"}
	want = mustCanonicalHash(t, map[string]interface{}{
		"message_type": "task_request", "payload": map[string]interface{}{}})
	if got, err := TaskHash(noPayload); err != nil || got != want {
		t.Fatalf("missing payload: %s (%v), want %s", got, err, want)
	}
	// A null message_type member is dropped (Python: None -> removed).
	nullType := map[string]interface{}{"message_type": nil, "payload": map[string]interface{}{"k": json.Number("1")}}
	want = mustCanonicalHash(t, map[string]interface{}{"payload": map[string]interface{}{"k": json.Number("1")}})
	if got, err := TaskHash(nullType); err != nil || got != want {
		t.Fatalf("null message_type: %s (%v), want %s", got, err, want)
	}
	// null elements inside arrays are kept, so they change the hash.
	a1, _ := TaskHash(map[string]interface{}{"message_type": "t", "payload": map[string]interface{}{"l": []interface{}{"x"}}})
	a2, _ := TaskHash(map[string]interface{}{"message_type": "t", "payload": map[string]interface{}{"l": []interface{}{"x", nil}}})
	if a1 == a2 {
		t.Fatal("null array elements must be kept in the canonical form")
	}
}

func mustCanonicalHash(t *testing.T, v interface{}) string {
	t.Helper()
	h, err := CanonicalHash(v)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestTaskHashRejectsAllFloatForms(t *testing.T) {
	for name, val := range map[string]interface{}{
		"float64":           float64(1.5),
		"float64 integral":  float64(3),
		"float32":           float32(1),
		"json.Number 1.5":   json.Number("1.5"),
		"json.Number 1.0":   json.Number("1.0"),
		"json.Number 1e2":   json.Number("1e2"),
		"nested in array":   []interface{}{map[string]interface{}{"x": 2.5}},
		"nested in objects": map[string]interface{}{"a": map[string]interface{}{"b": 0.1}},
	} {
		msg := map[string]interface{}{"message_type": "t", "payload": map[string]interface{}{"v": val}}
		if _, err := TaskHash(msg); err == nil {
			t.Errorf("%s: TaskHash must reject floating point values", name)
		}
	}
	// ... and the autonomy gate turns that into an EVL-008 rejection.
	v := loadApprovalVectors(t)
	_, pub := vectorKey(t, v)
	env := vectorEnv(t, v, pub, vectorApprovedAt(t, v))
	v.Message["payload"].(map[string]interface{})["speed"] = json.Number("1.5")
	res := env.evl.Validate(vectorMessage(v, v.Approval))
	if res.Status != "REJECT" || res.Code != EVL008 || !strings.Contains(res.Reason, "cannot be canonically hashed") {
		t.Fatalf("float payload must be rejected by the gate: %+v", res)
	}
}
