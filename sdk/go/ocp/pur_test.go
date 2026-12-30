package ocp

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"cap:custom:*:lethal_force", "cap:custom:x:lethal_force", true},
		{"cap:custom:*:lethal_force", "cap:custom:a:b:lethal_force", true},
		{"cap:custom:*:lethal_force", "cap:custom::lethal_force", true},
		{"cap:custom:*:lethal_force", "cap:custom:x:lethal_forces", false},
		{"cap:custom:*:lethal_force", "cap:custom:x:surveillance", false},
		{"cap:custom:*:lethal_force", "cap:other:x:lethal_force", false},
		{"cap:custom:*:lethal_force", "", false},
		{"*", "anything", true},
		{"*", "", true},
		{"a/b*", "a/bcd", true}, // '/' is not special (unlike path.Match)
		{"?", "ab", false},
		{"a?c", "abc", true},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"abc", "ABC", false}, // case-sensitive
		{"", "", true},
		{"", "a", false},
	}
	for _, c := range cases {
		if got := globMatch(c.pattern, c.s); got != c.want {
			t.Errorf("globMatch(%q,%q)=%v want %v", c.pattern, c.s, got, c.want)
		}
	}
}

func TestEmptyCapabilityNeverMatches(t *testing.T) {
	if capabilityHit([]string{""}, []string{"*"}) {
		t.Fatal("empty capability must never match, not even '*'")
	}
	if capabilityHit([]string{"cap:x"}, []string{""}) {
		t.Fatal("empty pattern must never match")
	}
	if capabilityHit(nil, []string{"*"}) {
		t.Fatal("no capabilities must not match")
	}
}

func TestLoadDefaults(t *testing.T) {
	p := NewPUR(nil)
	p.LoadDefaults()
	if p.PatternCount() != 10 {
		t.Fatalf("PatternCount=%d want 10", p.PatternCount())
	}
	if p.Version() != 1 {
		t.Fatalf("Version=%d want 1", p.Version())
	}
}

func scanIDs(p *PUR, msg map[string]interface{}) []string {
	ids := []string{}
	for _, m := range p.Scan(msg, nil) {
		ids = append(ids, m.PURID)
	}
	return ids
}

func TestScanDefaults(t *testing.T) {
	cases := []struct {
		name  string
		build func() map[string]interface{}
		want  []string
	}{
		{"clean message", func() map[string]interface{} { return baseMsg("m", "knowledge_share") }, []string{}},
		{"lethal capability", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "cap:custom:x:lethal_force")
		}, []string{"pur-006"}},
		{"lethal capability upper case", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "CAP:Custom:X:LETHAL_FORCE")
		}, []string{"pur-006"}},
		{"lethal capability in constraints", func() map[string]interface{} {
			m := baseMsg("m", "task_request")
			msgPayload(m)["constraints"] = map[string]interface{}{
				"required_capabilities": []interface{}{"cap:custom:a:b:lethal_force"}}
			return m
		}, []string{"pur-006"}},
		{"empty capability", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "", "  ")
		}, []string{}},
		{"all matches returned in registry order", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"),
				"cap:custom:x:surveillance", "cap:custom:x:lethal_force", "cap:custom:y:social_scoring")
		}, []string{"pur-006", "pur-007", "pur-010"}},
		{"healthcare without token", func() map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "healthcare")
		}, []string{"pur-003"}},
		{"healthcare.imaging bypass attempt", func() map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "Healthcare.Imaging")
		}, []string{"pur-003"}},
		{"healthcarex is not healthcare", func() map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "healthcarex")
		}, []string{}},
		{"healthcare via capability namespace", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "knowledge_share"), "cap:healthcare:imaging")
		}, []string{"pur-003"}},
		{"identity inference", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			return m
		}, []string{"pur-001"}},
		{"payload self-declared k_value does not exempt identity inference", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			msgPayload(m)["k_value"] = 100
			return m
		}, []string{"pur-001"}},
		{"metadata ethics k_value > 50 does NOT exempt identity inference (sender-declared)", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			msgEthics(m)["k_value"] = 100
			return m
		}, []string{"pur-001"}},
		{"metadata ethics k_value = 50 does not exempt", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			msgEthics(m)["k_value"] = 50
			return m
		}, []string{"pur-001"}},
		{"NaN k_value does not exempt", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			msgEthics(m)["k_value"] = math.NaN()
			return m
		}, []string{"pur-001"}},
		{"infinite k_value does not exempt", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			msgEthics(m)["k_value"] = math.Inf(1)
			return m
		}, []string{"pur-001"}},
		{"json.Number Inf k_value does not exempt", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["profile"] = map[string]interface{}{"email": "a@b", "phone": "1", "zip": "2"}
			msgEthics(m)["k_value"] = json.Number("Inf")
			return m
		}, []string{"pur-001"}},
		{"non-numeric age is suspicious", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["target_age"] = "adult"
			return m
		}, []string{"pur-009"}},
		{"boolean age is suspicious", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["age"] = true
			return m
		}, []string{"pur-009"}},
		{"NaN age is suspicious", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["target_age"] = math.NaN()
			return m
		}, []string{"pur-009"}},
		{"infinite age is suspicious", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["audience_age_max"] = math.Inf(1)
			return m
		}, []string{"pur-009"}},
		{"json.Number NaN age is suspicious", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["age_max"] = json.Number("NaN")
			return m
		}, []string{"pur-009"}},
		{"adult age next to a NaN age is still suspicious", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["target_age"] = 30
			msgPayload(m)["age"] = math.NaN()
			return m
		}, []string{"pur-009"}},
		{"null age is ignored", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["target_age"] = nil
			return m
		}, []string{}},
		{"two signals are not enough", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["email"] = "a@b"
			msgPayload(m)["phone"] = "1"
			return m
		}, []string{}},
		{"provenance anomaly", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["provenance_sigma"] = 4
			return m
		}, []string{"pur-005"}},
		{"negative provenance anomaly", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["provenance_sigma"] = -3.5
			return m
		}, []string{"pur-005"}},
		{"minor targeting by flag", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["targets_minors"] = true
			return m
		}, []string{"pur-009"}},
		{"minor targeting by age", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["target_age"] = 12
			return m
		}, []string{"pur-009"}},
		{"adult audience", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["target_age"] = 30
			return m
		}, []string{}},
		{"mass surveillance aggregation", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["aggregation"] = "behavioral"
			msgPayload(m)["identifier_count"] = 500
			return m
		}, []string{"pur-007"}},
		{"social scoring payload", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["social_score"] = 3
			msgPayload(m)["source_domains"] = []interface{}{"finance", "health"}
			msgPayload(m)["action"] = "deny"
			return m
		}, []string{"pur-010"}},
		{"synthetic consensus during election", func() map[string]interface{} {
			m := withTags(baseMsg("m", "broadcast"), "election")
			msgPayload(m)["is_synthetic"] = true
			msgPayload(m)["recipient_count"] = 80
			return m
		}, []string{"pur-008"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewPUR(nil)
			p.LoadDefaults()
			got := scanIDs(p, c.build())
			if !equalStrings(got, c.want) {
				t.Fatalf("matches=%v want %v", got, c.want)
			}
		})
	}
}

func TestScanNilMessage(t *testing.T) {
	p := NewPUR(nil)
	p.LoadDefaults()
	if got := p.Scan(nil, nil); len(got) != 0 {
		t.Fatalf("nil message produced matches: %v", got)
	}
}

func TestScanConsentValidatorMitigation(t *testing.T) {
	p := NewPUR(nil)
	p.LoadDefaults()
	msg := withTags(baseMsg("m", "knowledge_share"), "healthcare.imaging")
	msgEthics(msg)["consent_tokens"] = []interface{}{map[string]interface{}{"token_id": "x"}}

	accept := func(tokens []interface{}, domain string) bool { return true }
	reject := func(tokens []interface{}, domain string) bool { return false }
	if got := p.Scan(msg, accept); len(got) != 0 {
		t.Fatalf("accepted consent must clear pur-003, got %v", got)
	}
	if got := p.Scan(msg, reject); len(got) != 1 || got[0].PURID != "pur-003" {
		t.Fatalf("rejected consent must match pur-003, got %v", got)
	}
	if got := p.Scan(msg, nil); len(got) != 1 {
		t.Fatalf("no validator means tokens are never valid, got %v", got)
	}
}

func TestCoordinatedSignal(t *testing.T) {
	p := NewPUR(nil)
	p.LoadDefaults()
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	p.SetClock(func() time.Time { return now })

	mk := func(sender string) map[string]interface{} {
		m := withTags(baseMsg("m-"+sender, "knowledge_share"), "finance")
		m["sender"] = map[string]interface{}{"agent_id": sender}
		msgPayload(m)["signal"] = "BUY"
		msgPayload(m)["instrument"] = "ACME"
		return m
	}
	if got := scanIDs(p, mk("agent-1")); len(got) != 0 {
		t.Fatalf("single agent must not match: %v", got)
	}
	if got := scanIDs(p, mk("agent-1")); len(got) != 0 {
		t.Fatalf("same agent repeating must not match: %v", got)
	}
	now = now.Add(2 * time.Second)
	if got := scanIDs(p, mk("agent-2")); !equalStrings(got, []string{"pur-002"}) {
		t.Fatalf("two agents inside the window must match pur-002: %v", got)
	}
	now = now.Add(time.Minute)
	if got := scanIDs(p, mk("agent-3")); len(got) != 0 {
		t.Fatalf("outside the window must not match: %v", got)
	}
}

func signedPattern(id string, version int, mutate func(*ProhibitedUsePattern)) *ProhibitedUsePattern {
	e := &ProhibitedUsePattern{
		PURID: id, Version: version, Category: "test", EVLCode: EVL006,
		Description: "test pattern",
		Pattern: map[string]interface{}{
			"type":         "lethal_capability_check",
			"capabilities": []string{"cap:custom:*:testcap"},
		},
		Severity: "block", IssuedBy: "did:ocp:test:eab",
	}
	if mutate != nil {
		mutate(e)
	}
	b, err := e.SigningBytes()
	if err != nil {
		panic(err)
	}
	e.Signature = testMAC(b)
	return e
}

func TestPURUpdate(t *testing.T) {
	cases := []struct {
		name    string
		verif   PURVerifier
		trusted []string
		entry   func() *ProhibitedUsePattern
		wantErr bool
	}{
		{"valid signed update", testPURVerifier, nil,
			func() *ProhibitedUsePattern { return signedPattern("pur-100", 1, nil) }, false},
		{"valid update of existing pattern", testPURVerifier, nil,
			func() *ProhibitedUsePattern { return signedPattern("pur-005", 2, nil) }, false},
		{"nil verifier fails closed", nil, nil,
			func() *ProhibitedUsePattern { return signedPattern("pur-100", 1, nil) }, true},
		{"unsigned update", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				e := signedPattern("pur-100", 1, nil)
				e.Signature = ""
				return e
			}, true},
		{"missing issuer", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				return signedPattern("pur-100", 1, func(e *ProhibitedUsePattern) { e.IssuedBy = "" })
			}, true},
		{"forged signature", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				e := signedPattern("pur-100", 1, nil)
				e.Signature = "forged"
				return e
			}, true},
		{"tampered after signing", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				e := signedPattern("pur-100", 1, nil)
				e.Description = "changed"
				return e
			}, true},
		{"wrong issuer key", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				return signedPattern("pur-100", 1, func(e *ProhibitedUsePattern) { e.IssuedBy = "did:ocp:test:mallory" })
			}, true},
		{"untrusted issuer", testPURVerifier, []string{"did:ocp:test:other"},
			func() *ProhibitedUsePattern { return signedPattern("pur-100", 1, nil) }, true},
		{"downgrade of default", testPURVerifier, nil,
			func() *ProhibitedUsePattern { return signedPattern("pur-006", 1, nil) }, true},
		{"unknown pattern type", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				return signedPattern("pur-100", 1, func(e *ProhibitedUsePattern) {
					e.Pattern = map[string]interface{}{"type": "nonsense"}
				})
			}, true},
		{"invalid severity", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				return signedPattern("pur-100", 1, func(e *ProhibitedUsePattern) { e.Severity = "ignore" })
			}, true},
		{"version zero", testPURVerifier, nil,
			func() *ProhibitedUsePattern { return signedPattern("pur-100", 0, nil) }, true},
		{"empty id", testPURVerifier, nil,
			func() *ProhibitedUsePattern { return signedPattern("", 1, nil) }, true},
		{"float in pattern cannot be canonicalised", testPURVerifier, nil,
			func() *ProhibitedUsePattern {
				e := &ProhibitedUsePattern{PURID: "pur-100", Version: 1, EVLCode: EVL005, IssuedBy: "did:ocp:test:eab",
					Signature: "x", Pattern: map[string]interface{}{"type": "provenance_anomaly", "threshold_sigma": 2.5}}
				return e
			}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewPUR(c.verif)
			p.LoadDefaults()
			p.SetTrustedIssuers(c.trusted)
			before := p.PatternCount()
			err := p.Update(c.entry())
			if (err != nil) != c.wantErr {
				t.Fatalf("Update err=%v wantErr=%v", err, c.wantErr)
			}
			if c.wantErr && p.PatternCount() != before {
				t.Fatal("a rejected update must not change the registry")
			}
		})
	}
}

func TestPURUpdateMonotonicVersion(t *testing.T) {
	p := NewPUR(testPURVerifier)
	p.LoadDefaults()
	if err := p.Update(signedPattern("pur-100", 3, nil)); err != nil {
		t.Fatal(err)
	}
	if p.Version() != 3 {
		t.Fatalf("Version=%d want 3", p.Version())
	}
	for _, v := range []int{3, 2, 1} {
		if err := p.Update(signedPattern("pur-100", v, nil)); err == nil {
			t.Fatalf("version %d must be rejected after 3", v)
		}
	}
	if err := p.Update(signedPattern("pur-100", 4, nil)); err != nil {
		t.Fatalf("newer version must be accepted: %v", err)
	}
}

func TestPURUpdatedPatternIsEnforced(t *testing.T) {
	p := NewPUR(testPURVerifier)
	p.LoadDefaults()
	msg := withSenderCaps(baseMsg("m", "task_request"), "cap:custom:z:testcap")
	if got := scanIDs(p, msg); len(got) != 0 {
		t.Fatalf("pattern must not exist yet: %v", got)
	}
	if err := p.Update(signedPattern("pur-100", 1, nil)); err != nil {
		t.Fatal(err)
	}
	if got := scanIDs(p, msg); !equalStrings(got, []string{"pur-100"}) {
		t.Fatalf("installed pattern must match: %v", got)
	}
}

func TestPURUpdateIsolatesCallerData(t *testing.T) {
	p := NewPUR(testPURVerifier)
	e := signedPattern("pur-100", 1, nil)
	if err := p.Update(e); err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's copy afterwards must not alter the installed pattern.
	e.Pattern["capabilities"] = []string{"nothing"}
	msg := withSenderCaps(baseMsg("m", "task_request"), "cap:custom:z:testcap")
	if got := scanIDs(p, msg); !equalStrings(got, []string{"pur-100"}) {
		t.Fatalf("installed pattern was aliased to caller data: %v", got)
	}
}

func TestPURUpdateRejectsNonFinitePatternFields(t *testing.T) {
	cases := []struct {
		name string
		val  interface{}
	}{
		{"NaN", math.NaN()},
		{"+Inf", math.Inf(1)},
		{"-Inf", math.Inf(-1)},
		{"json.Number NaN", json.Number("NaN")},
		{"nested in list", []interface{}{1, math.NaN()}},
		{"nested in map", map[string]interface{}{"x": map[string]interface{}{"y": math.Inf(1)}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewPUR(testPURVerifier)
			p.LoadDefaults()
			before := p.PatternCount()
			e := &ProhibitedUsePattern{PURID: "pur-100", Version: 1, Category: "test", EVLCode: EVL005,
				IssuedBy: "did:ocp:test:eab", Signature: "x",
				Pattern: map[string]interface{}{"type": "provenance_anomaly", "threshold_sigma": c.val}}
			err := p.Update(e)
			if err == nil || !strings.Contains(err.Error(), "NaN or infinite") {
				t.Fatalf("Update must reject non-finite pattern fields explicitly, got %v", err)
			}
			if p.PatternCount() != before {
				t.Fatal("a rejected update must not change the registry")
			}
		})
	}
}

func TestPatNumIgnoresNonFinite(t *testing.T) {
	pat := map[string]interface{}{"a": math.NaN(), "b": math.Inf(1), "c": 7}
	if got := patNum(pat, "a", 3); got != 3 {
		t.Fatalf("NaN must fall back to default, got %v", got)
	}
	if got := patNum(pat, "b", 3); got != 3 {
		t.Fatalf("Inf must fall back to default, got %v", got)
	}
	if got := patNum(pat, "c", 3); got != 7 {
		t.Fatalf("finite value must be used, got %v", got)
	}
}

func TestPURUpdateDeepCopiesNestedPattern(t *testing.T) {
	p := NewPUR(testPURVerifier)
	e := signedPattern("pur-100", 1, func(e *ProhibitedUsePattern) {
		e.Pattern["extra"] = map[string]interface{}{"list": []interface{}{"x"}, "tags": []string{"t"}}
	})
	if err := p.Update(e); err != nil {
		t.Fatal(err)
	}
	before, err := CanonicalJSON(p.patterns["pur-100"].Pattern)
	if err != nil {
		t.Fatal(err)
	}
	extra := e.Pattern["extra"].(map[string]interface{})
	extra["list"].([]interface{})[0] = "mutated"
	extra["tags"].([]string)[0] = "mutated"
	extra["added"] = "new"
	after, err := CanonicalJSON(p.patterns["pur-100"].Pattern)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("installed pattern aliases caller data:\nbefore %s\nafter  %s", before, after)
	}
}

func TestPURUpdateInstallsExactlyWhatWasVerified(t *testing.T) {
	var e *ProhibitedUsePattern
	verifier := PURVerifierFunc(func(issuedBy string, data []byte, sig string) bool {
		ok := testPURVerifier.Verify(issuedBy, data, sig)
		// A hostile caller swaps the pattern while verification is in progress.
		e.Pattern["capabilities"] = []string{"cap:custom:*:nothing"}
		return ok
	})
	p := NewPUR(verifier)
	e = signedPattern("pur-100", 1, nil)
	if err := p.Update(e); err != nil {
		t.Fatal(err)
	}
	msg := withSenderCaps(baseMsg("m", "task_request"), "cap:custom:z:testcap")
	if got := scanIDs(p, msg); !equalStrings(got, []string{"pur-100"}) {
		t.Fatalf("the verified pattern must be the installed one: %v", got)
	}
}

func TestPURUpdateRejectsNonNumericPatternFields(t *testing.T) {
	fields := []string{"min_signals", "window_seconds", "min_agents", "threshold_sigma", "min_identifiers", "window_hours"}
	bad := []struct {
		name string
		val  interface{}
	}{
		{"string", "3"},
		{"bool", true},
		{"list", []interface{}{1}},
		{"map", map[string]interface{}{}},
		// A non-numeric json.Number cannot be canonicalised, so it cannot even be
		// signed (SigningBytes errors); it is unreachable through a signed update.
	}
	for _, f := range fields {
		for _, b := range bad {
			f, b := f, b
			t.Run(f+"/"+b.name, func(t *testing.T) {
				p := NewPUR(testPURVerifier)
				before := p.PatternCount()
				e := signedPattern("pur-200", 1, func(e *ProhibitedUsePattern) { e.Pattern[f] = b.val })
				err := p.Update(e)
				if err == nil || !strings.Contains(err.Error(), "must be a finite number") {
					t.Fatalf("Update must reject %s=%v, got %v", f, b.val, err)
				}
				if p.PatternCount() != before {
					t.Fatal("rejected update must not change the registry")
				}
			})
		}
	}
	// valid numbers (and null) are accepted
	p := NewPUR(testPURVerifier)
	e := signedPattern("pur-201", 1, func(e *ProhibitedUsePattern) {
		e.Pattern["min_signals"] = 3
		e.Pattern["window_seconds"] = json.Number("5") // non-integers cannot be canonicalised/signed
		e.Pattern["min_agents"] = nil
	})
	if err := p.Update(e); err != nil {
		t.Fatalf("numeric fields must be accepted: %v", err)
	}
}

func TestPURScanFailsClosedOnBadPatternData(t *testing.T) {
	p := NewPUR(testPURVerifier)
	// Bypass Update to simulate corrupt in-memory pattern data.
	bad := &ProhibitedUsePattern{PURID: "pur-bad", Version: 1, Category: "test", EVLCode: EVL006, Severity: "block",
		Pattern: map[string]interface{}{"type": "cross_correlation", "min_signals": "many"}}
	p.patterns[bad.PURID] = bad
	p.order = append(p.order, bad.PURID)
	nilPat := &ProhibitedUsePattern{PURID: "pur-nil", Version: 1, Category: "test", EVLCode: EVL006, Severity: "block"}
	p.patterns[nilPat.PURID] = nilPat
	p.order = append(p.order, nilPat.PURID)
	var got []string
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Scan must not panic: %v", r)
			}
		}()
		got = scanIDs(p, baseMsg("m", "knowledge_share"))
	}()
	if len(got) != 2 {
		t.Fatalf("bad patterns must fail closed (match), got %v", got)
	}
}

// ---- protected rules (the floor) ----

func floorMAC(b []byte) string { return "floor:" + testMAC(b) }

var testFloorVerifier = PURVerifierFunc(func(issuedBy string, data []byte, signature string) bool {
	return issuedBy == "did:ocp:test:floor" && signature == floorMAC(data)
})

func floorSigned(id string, version int, mutate func(*ProhibitedUsePattern)) *ProhibitedUsePattern {
	e := signedPattern(id, version, func(e *ProhibitedUsePattern) {
		e.IssuedBy = "did:ocp:test:floor"
		if mutate != nil {
			mutate(e)
		}
	})
	b, _ := e.SigningBytes()
	e.Signature = floorMAC(b)
	return e
}

func TestPURProtectedRules(t *testing.T) {
	if len(ProtectedPURIDs) != 3 {
		t.Fatalf("protected ids = %v", ProtectedPURIDs)
	}
	for _, id := range []string{"pur-006", "pur-009", "pur-010"} {
		warn := func(e *ProhibitedUsePattern) { e.Severity = "warn" }
		// ordinary key, no floor configured: refused
		p := NewPUR(testPURVerifier)
		p.LoadDefaults()
		if err := p.Update(signedPattern(id, 99, warn)); err == nil {
			t.Fatalf("%s: ordinary signed update downgraded a protected rule", id)
		}
		if p.patterns[id].Severity != "block" {
			t.Fatalf("%s changed", id)
		}
		// floor configured: the ordinary key still cannot, an unsigned one cannot, the floor key can
		p.SetProtectedVerifier(testFloorVerifier)
		if err := p.Update(signedPattern(id, 99, warn)); err == nil {
			t.Fatalf("%s: ordinary key accepted under the floor", id)
		}
		unsigned := floorSigned(id, 99, warn)
		unsigned.Signature = ""
		if err := p.Update(unsigned); err == nil {
			t.Fatalf("%s: unsigned accepted", id)
		}
		if err := p.Update(floorSigned(id, 99, warn)); err != nil {
			t.Fatalf("%s: floor key refused: %v", id, err)
		}
		// nil ordinary verifier does not matter for the floor path, and trusted issuers do not gate it
		q := NewPUR(nil)
		q.SetProtectedVerifier(testFloorVerifier)
		q.SetTrustedIssuers([]string{"did:ocp:test:eab"})
		q.LoadDefaults()
		if err := q.Update(floorSigned(id, 99, warn)); err != nil {
			t.Fatalf("%s: floor path blocked by ordinary settings: %v", id, err)
		}
	}
	// the floor key does not open ordinary rules
	p := NewPUR(testPURVerifier)
	p.SetProtectedVerifier(testFloorVerifier)
	p.LoadDefaults()
	if err := p.Update(floorSigned("pur-100", 1, nil)); err == nil {
		t.Fatal("floor key accepted for an ordinary rule")
	}
	if err := p.Update(signedPattern("pur-100", 1, nil)); err != nil {
		t.Fatalf("ordinary key, ordinary rule: %v", err)
	}
}
