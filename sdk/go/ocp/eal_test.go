package ocp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// loadVectors decodes sdk/test-vectors/eal_vectors.json with UseNumber so that
// integers stay exact and floats can be detected.
func loadVectors(t *testing.T) map[string]interface{} {
	t.Helper()
	path := filepath.Join("..", "..", "test-vectors", "eal_vectors.json")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open vectors %s: %v", path, err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.UseNumber()
	var v map[string]interface{}
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return v
}

func vecList(t *testing.T, v map[string]interface{}, key string) []interface{} {
	t.Helper()
	l, ok := v[key].([]interface{})
	if !ok || len(l) == 0 {
		t.Fatalf("vectors: %q missing or empty", key)
	}
	return l
}

func vecMap(t *testing.T, v interface{}) map[string]interface{} {
	t.Helper()
	m, ok := v.(map[string]interface{})
	if !ok {
		t.Fatalf("vectors: expected object, got %T", v)
	}
	return m
}

func vecStr(t *testing.T, m map[string]interface{}, key string) string {
	t.Helper()
	s, ok := m[key].(string)
	if !ok {
		t.Fatalf("vectors: %q is not a string", key)
	}
	return s
}

func TestVectorsGenesis(t *testing.T) {
	v := loadVectors(t)
	if got := vecStr(t, v, "genesis_prev_hash"); got != GenesisHash {
		t.Fatalf("genesis %q != GenesisHash", got)
	}
}

func TestTimestampVectors(t *testing.T) {
	v := loadVectors(t)
	for _, raw := range vecList(t, v, "timestamp_vectors") {
		m := vecMap(t, raw)
		in := vecStr(t, m, "input")
		want := vecStr(t, m, "canonical")
		t.Run(in, func(t *testing.T) {
			ts, err := ParseTimestamp(in)
			if err != nil {
				t.Fatalf("ParseTimestamp(%q): %v", in, err)
			}
			if got := FormatTimestamp(ts); got != want {
				t.Fatalf("FormatTimestamp=%q want %q", got, want)
			}
		})
	}
}

func TestTimestampRejectsNaive(t *testing.T) {
	for _, in := range []string{"2026-11-05T12:00:00", "2026-11-05", "", "garbage"} {
		if _, err := ParseTimestamp(in); err == nil {
			t.Errorf("ParseTimestamp(%q) must fail", in)
		}
	}
}

func TestCanonicalJSONVectors(t *testing.T) {
	v := loadVectors(t)
	for _, raw := range vecList(t, v, "canonical_json_vectors") {
		m := vecMap(t, raw)
		name := vecStr(t, m, "name")
		t.Run(name, func(t *testing.T) {
			got, err := CanonicalJSON(m["input"])
			if err != nil {
				t.Fatalf("CanonicalJSON: %v", err)
			}
			if want := vecStr(t, m, "canonical_json"); got != want {
				t.Fatalf("canonical json\n got  %s\n want %s", got, want)
			}
			h, err := CanonicalHash(m["input"])
			if err != nil {
				t.Fatalf("CanonicalHash: %v", err)
			}
			if want := vecStr(t, m, "sha3_256"); h != want {
				t.Fatalf("hash %s want %s", h, want)
			}
		})
	}
}

func TestEntryVectors(t *testing.T) {
	v := loadVectors(t)
	for _, raw := range vecList(t, v, "entry_vectors") {
		m := vecMap(t, raw)
		name := vecStr(t, m, "name")
		entry := vecMap(t, m["entry"])
		wantCanon := vecStr(t, m, "canonical_json")
		wantSigning := vecStr(t, m, "signing_json")
		wantHash := vecStr(t, m, "entry_hash")
		t.Run(name, func(t *testing.T) {
			// Directly from the raw JSON object.
			got, err := CanonicalJSON(entry)
			if err != nil {
				t.Fatalf("CanonicalJSON(raw): %v", err)
			}
			if got != wantCanon {
				t.Fatalf("raw canonical\n got  %s\n want %s", got, wantCanon)
			}
			noSig := map[string]interface{}{}
			for k, val := range entry {
				if k != "signature" {
					noSig[k] = val
				}
			}
			gotSigning, err := CanonicalJSON(noSig)
			if err != nil || gotSigning != wantSigning {
				t.Fatalf("raw signing json mismatch (err=%v)\n got  %s\n want %s", err, gotSigning, wantSigning)
			}
			if h, err := CanonicalHash(entry); err != nil || h != wantHash {
				t.Fatalf("raw hash %s (err=%v) want %s", h, err, wantHash)
			}

			// Through the typed entry.
			e, err := EntryFromMap(entry)
			if err != nil {
				t.Fatalf("EntryFromMap: %v", err)
			}
			if c, err := e.CanonicalJSON(); err != nil || c != wantCanon {
				t.Fatalf("entry canonical (err=%v)\n got  %s\n want %s", err, c, wantCanon)
			}
			sb, err := e.SigningBytes()
			if err != nil || string(sb) != wantSigning {
				t.Fatalf("entry signing bytes (err=%v)\n got  %s\n want %s", err, sb, wantSigning)
			}
			if h, err := e.ComputeHash(); err != nil || h != wantHash {
				t.Fatalf("entry hash %s (err=%v) want %s", h, err, wantHash)
			}
		})
	}
}

func chainEntriesFromVectors(t *testing.T) ([]*EALEntry, string) {
	t.Helper()
	v := loadVectors(t)
	cv := vecMap(t, v["chain_vectors"])
	var entries []*EALEntry
	prev := GenesisHash
	for i, raw := range vecList(t, cv, "entries") {
		m := vecMap(t, raw)
		entry := vecMap(t, m["entry"])
		e, err := EntryFromMap(entry)
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if e.PrevHash != prev {
			t.Fatalf("entry %d prev_hash %s, expected %s", i, e.PrevHash, prev)
		}
		c, err := e.CanonicalJSON()
		if err != nil || c != vecStr(t, m, "canonical_json") {
			t.Fatalf("entry %d canonical json mismatch (err=%v)\n got  %s", i, err, c)
		}
		h, err := e.ComputeHash()
		if err != nil || h != vecStr(t, m, "entry_hash") {
			t.Fatalf("entry %d hash %s (err=%v) want %s", i, h, err, vecStr(t, m, "entry_hash"))
		}
		prev = h
		entries = append(entries, e)
	}
	head := vecStr(t, cv, "head_hash")
	if prev != head {
		t.Fatalf("recomputed head %s != head_hash %s", prev, head)
	}
	return entries, head
}

func TestChainVectors(t *testing.T) {
	entries, head := chainEntriesFromVectors(t)
	sigVerifier := EALVerifierFunc(func(data []byte, sig string) bool { return strings.HasPrefix(sig, "sig-") })
	anchor := &EALAnchor{Head: head, Length: len(entries)}

	got, err := VerifyEntries(entries, sigVerifier, anchor)
	if err != nil {
		t.Fatalf("VerifyEntries(valid): %v", err)
	}
	if got != head {
		t.Fatalf("head %s want %s", got, head)
	}

	t.Run("tampered middle entry", func(t *testing.T) {
		es := cloneAll(entries)
		reason := "tampered"
		es[1].EVLReason = &reason
		if _, err := VerifyEntries(es, sigVerifier, anchor); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("tampered last entry detected by anchor", func(t *testing.T) {
		es := cloneAll(entries)
		es[2].MessageID = "msg-forged"
		if _, err := VerifyEntries(es, sigVerifier, anchor); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("truncated tail", func(t *testing.T) {
		es := cloneAll(entries)[:2]
		if _, err := VerifyEntries(es, sigVerifier, anchor); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("truncated head", func(t *testing.T) {
		es := cloneAll(entries)[1:]
		if _, err := VerifyEntries(es, sigVerifier, anchor); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("missing signature", func(t *testing.T) {
		es := cloneAll(entries)
		es[1].Signature = ""
		if _, err := VerifyEntries(es, sigVerifier, anchor); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("rejecting verifier", func(t *testing.T) {
		deny := EALVerifierFunc(func([]byte, string) bool { return false })
		if _, err := VerifyEntries(entries, deny, anchor); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("wrong anchor head", func(t *testing.T) {
		bad := &EALAnchor{Head: strings.Repeat("a", 64), Length: len(entries)}
		if _, err := VerifyEntries(entries, sigVerifier, bad); !errors.Is(err, ErrEALIntegrity) {
			t.Fatalf("expected integrity error, got %v", err)
		}
	})
	t.Run("extension of anchored head is fine", func(t *testing.T) {
		short := &EALAnchor{Head: vecChainHash(t, entries, 1), Length: 2}
		if _, err := VerifyEntries(entries, sigVerifier, short); err != nil {
			t.Fatalf("valid extension rejected: %v", err)
		}
	})
}

func vecChainHash(t *testing.T, entries []*EALEntry, idx int) string {
	t.Helper()
	h, err := entries[idx].ComputeHash()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func cloneAll(in []*EALEntry) []*EALEntry {
	out := make([]*EALEntry, 0, len(in))
	for _, e := range in {
		out = append(out, e.Clone())
	}
	return out
}

func TestCanonicalJSONEscapes(t *testing.T) {
	cases := []struct {
		name string
		in   interface{}
		want string
	}{
		{"del and control", map[string]interface{}{"s": "a\x00b\x1fc\x7fd"}, `{"s":"a\u0000b\u001fc\u007fd"}`},
		{"short escapes", "\"\\\b\f\n\r\t/", `"\"\\\b\f\n\r\t/"`},
		{"bmp", "\u00e9\u4e2d", `"\u00e9\u4e2d"`},
		{"surrogate pair", "\U0001F600", `"\ud83d\ude00"`},
		{"highest rune", "\U0010FFFF", `"\udbff\udfff"`},
		{"key order", map[string]interface{}{"b": 1, "a": 2, "A": 3, "\u00e9": 4}, `{"A":3,"a":2,"b":1,"\u00e9":4}`},
		{"nil member dropped, nil element kept", map[string]interface{}{"a": nil, "b": []interface{}{nil, map[string]interface{}{"c": nil, "d": 1}}}, `{"b":[null,{"d":1}]}`},
		{"empty containers", map[string]interface{}{"a": []interface{}{}, "b": map[string]interface{}{}}, `{"a":[],"b":{}}`},
		{"int64", map[string]interface{}{"n": int64(-9007199254740991)}, `{"n":-9007199254740991}`},
		{"string slice", []string{"x", "y"}, `["x","y"]`},
		{"bool", []interface{}{true, false}, `[true,false]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := CanonicalJSON(c.in)
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if got != c.want {
				t.Fatalf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestCanonicalJSONRejects(t *testing.T) {
	cases := []struct {
		name string
		in   interface{}
	}{
		{"float64", map[string]interface{}{"x": 1.5}},
		{"integral float64", map[string]interface{}{"x": 2.0}},
		{"float32", float32(1)},
		{"json.Number float", json.Number("1.5")},
		{"json.Number exponent", json.Number("1e3")},
		{"invalid utf8", "bad\xff"},
		{"invalid utf8 key", map[string]interface{}{"k\xff": 1}},
		{"unsupported type", struct{}{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := CanonicalJSON(c.in); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func newSignedEAL(t *testing.T, n int) *EAL {
	t.Helper()
	l := NewEAL("did:ocp:test:node", EALSignerFunc(testSign), EALVerifierFunc(testVerify))
	for i := 0; i < n; i++ {
		_, err := l.Log(EALRecord{
			MessageID: fmt.Sprintf("msg-%d", i), MessageType: "knowledge_share",
			Sender: testSender, Receiver: testReceiver,
			ChecksPerformed: []string{"prohibited_use_scan"}, Result: "PASS",
		})
		if err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	return l
}

func TestEALLogAndVerify(t *testing.T) {
	l := newSignedEAL(t, 3)
	if l.Length() != 3 {
		t.Fatalf("length %d", l.Length())
	}
	if err := l.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if a := l.Anchor(); a.Length != 3 || len(a.Head) != 64 {
		t.Fatalf("bad anchor %+v", a)
	}
	es := l.Entries()
	if es[0].PrevHash != GenesisHash {
		t.Fatal("first entry must link to genesis")
	}
	for _, e := range es {
		if e.Signature == "" || !timestampRE.MatchString(e.Timestamp) || !strings.HasPrefix(e.EALID, "eal-") {
			t.Fatalf("malformed entry %+v", e)
		}
	}
	// Returned entries are copies: mutating them must not affect the log.
	es[0].Sender = "attacker"
	if err := l.VerifyChain(); err != nil {
		t.Fatalf("log affected by mutation of a returned copy: %v", err)
	}
	if got := l.Query(testSender, "", "PASS", 2); len(got) != 2 || got[0].MessageID != "msg-2" {
		t.Fatalf("Query newest-first failed: %+v", got)
	}
}

func TestEALLogValidation(t *testing.T) {
	l := NewEAL("n", nil, nil)
	if _, err := l.Log(EALRecord{Result: "MAYBE"}); err == nil {
		t.Fatal("invalid result must be rejected")
	}
	failing := NewEAL("n", EALSignerFunc(func([]byte) (string, error) { return "", errTest }), nil)
	if _, err := failing.Log(EALRecord{Result: "PASS"}); err == nil {
		t.Fatal("signer failure must fail the append")
	}
	if failing.Length() != 0 {
		t.Fatal("nothing may be appended when signing fails")
	}
}

func TestEALTamper(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(l *EAL)
	}{
		{"modified middle entry", func(l *EAL) { l.chain[1].MessageID = "forged" }},
		{"modified last entry", func(l *EAL) { l.chain[2].Receiver = "forged" }},
		{"truncated tail", func(l *EAL) { l.chain = l.chain[:2] }},
		{"stripped signature", func(l *EAL) { l.chain[0].Signature = "" }},
		{"swapped signatures", func(l *EAL) {
			l.chain[0].Signature, l.chain[1].Signature = l.chain[1].Signature, l.chain[0].Signature
		}},
		{"reordered entries", func(l *EAL) { l.chain[0], l.chain[1] = l.chain[1], l.chain[0] }},
		{"deleted middle entry", func(l *EAL) { l.chain = append(l.chain[:1], l.chain[2:]...) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newSignedEAL(t, 3)
			if err := l.VerifyChain(); err != nil {
				t.Fatalf("baseline chain must verify: %v", err)
			}
			c.tamper(l)
			err := l.VerifyChain()
			if err == nil {
				t.Fatal("tampering not detected")
			}
			if !errors.Is(err, ErrEALIntegrity) {
				t.Fatalf("error does not wrap ErrEALIntegrity: %v", err)
			}
		})
	}
}

func TestEALTruncationDetectedByPinnedAnchor(t *testing.T) {
	l := newSignedEAL(t, 3)
	pinned := l.Anchor()

	// An attacker who can rewrite in-memory state truncates the chain AND fixes
	// up the tracked head; only the externally pinned anchor still catches it.
	l.chain = l.chain[:2]
	h, err := l.chain[1].ComputeHash()
	if err != nil {
		t.Fatal(err)
	}
	l.lastHash = h
	l.anchor = EALAnchor{Head: h, Length: 2}

	if err := l.VerifyChain(); err != nil {
		t.Fatalf("self-consistent rewritten chain should pass the tracked check: %v", err)
	}
	if err := l.VerifyChainAgainst(pinned); !errors.Is(err, ErrEALIntegrity) {
		t.Fatalf("pinned anchor must detect truncation, got %v", err)
	}
}

func TestEALWithoutVerifierStillDetectsStructuralTamper(t *testing.T) {
	l := NewEAL("n", nil, nil)
	for i := 0; i < 3; i++ {
		if _, err := l.Log(EALRecord{MessageID: fmt.Sprintf("m%d", i), Result: "REJECT", Code: "EVL-007", Reason: "r"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.VerifyChain(); err != nil {
		t.Fatal(err)
	}
	l.chain[2].MessageID = "forged"
	if err := l.VerifyChain(); !errors.Is(err, ErrEALIntegrity) {
		t.Fatalf("last-entry modification must be detected via head, got %v", err)
	}
}

func TestEALConcurrentLog(t *testing.T) {
	l := NewEAL("n", EALSignerFunc(testSign), EALVerifierFunc(testVerify))
	const n = 50
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := l.Log(EALRecord{MessageID: fmt.Sprintf("m%d", i), Result: "PASS"})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Log: %v", err)
	}
	if l.Length() != n {
		t.Fatalf("length %d want %d", l.Length(), n)
	}
	if err := l.VerifyChain(); err != nil {
		t.Fatalf("chain forked or broken under concurrency: %v", err)
	}
}

func TestEntryFromMapRejectsUnknownAndBadTypes(t *testing.T) {
	cases := []struct {
		name string
		m    map[string]interface{}
	}{
		{"unknown field", map[string]interface{}{"eal_id": "x", "bogus": "y"}},
		{"bad string", map[string]interface{}{"eal_id": 5}},
		{"bad list", map[string]interface{}{"warnings": []interface{}{1}}},
		{"bad bool", map[string]interface{}{"power_dynamics_flag": "yes"}},
		{"bad int", map[string]interface{}{"generation_count_observed": "3"}},
		{"float int", map[string]interface{}{"generation_count_observed": json.Number("1.5")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := EntryFromMap(c.m); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestEALLogCopiesGenerationCount(t *testing.T) {
	l := NewEAL("node", EALSignerFunc(testSign), EALVerifierFunc(testVerify))
	g := int64(5)
	entry, err := l.Log(EALRecord{MessageID: "m", Result: "PASS", GenerationCountObserved: &g})
	if err != nil {
		t.Fatal(err)
	}
	// The caller changes its value after logging, and also mutates the
	// returned clone: neither may reach the stored entry.
	g = 99
	*entry.GenerationCountObserved = 77
	stored := l.Entries()[0]
	if stored.GenerationCountObserved == nil || *stored.GenerationCountObserved != 5 {
		t.Fatalf("stored generation_count_observed aliased the caller's pointer: %v", stored.GenerationCountObserved)
	}
	if err := l.VerifyChain(); err != nil {
		t.Fatalf("chain must still verify after the caller mutated its value: %v", err)
	}
}

func TestDeepCopyValueCopiesStringMaps(t *testing.T) {
	src := map[string]interface{}{"m": map[string]string{"k": "v"}}
	cp := deepCopyMap(src)
	src["m"].(map[string]string)["k"] = "changed"
	if cp["m"].(map[string]string)["k"] != "v" {
		t.Fatal("map[string]string must be deep copied")
	}
}

func TestEALRefusesASignerThatReturnsNothing(t *testing.T) {
	empty := NewEAL("n", EALSignerFunc(func([]byte) (string, error) { return "", nil }), nil)
	if _, err := empty.Log(EALRecord{Result: "PASS"}); err == nil {
		t.Fatal("an empty signature must fail the append instead of writing an unsigned entry")
	}
	if empty.Length() != 0 {
		t.Fatal("nothing may be appended when the signer returns an empty signature")
	}
}
