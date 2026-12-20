package ocp

import (
	"testing"
	"time"
)

func newTestCM(t *testing.T) *ConsentManager {
	t.Helper()
	cm, err := NewConsentManager(testConsentVerifier)
	if err != nil {
		t.Fatal(err)
	}
	return cm
}

func TestConsentManagerRequiresVerifier(t *testing.T) {
	cm, err := NewConsentManager(nil)
	if err == nil || cm != nil {
		t.Fatalf("nil verifier must be refused, got cm=%v err=%v", cm, err)
	}
}

func TestConsentValidateToken(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		token    func() interface{}
		domain   string
		subject  string
		audience string
		want     bool
	}{
		{"valid struct", func() interface{} { return signedToken(baseToken()) }, "healthcare", "", "", true},
		{"valid pointer", func() interface{} { s := signedToken(baseToken()); return &s }, "healthcare", "", "", true},
		{"valid map", func() interface{} { return tokenMap(baseToken()) }, "healthcare", "", "", true},
		{"dotted child domain", func() interface{} { return signedToken(baseToken()) }, "healthcare.imaging", "", "", true},
		{"no dot boundary", func() interface{} { return signedToken(baseToken()) }, "healthcarex", "", "", false},
		{"parent domain not covered by child scope", func() interface{} {
			tk := baseToken()
			tk.Scope = "healthcare.oncology"
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"empty domain", func() interface{} { return signedToken(baseToken()) }, "", "", "", false},
		{"forged signature", func() interface{} {
			tk := baseToken()
			tk.Signature = "forged"
			return tk
		}, "healthcare", "", "", false},
		{"tampered scope after signing", func() interface{} {
			tk := signedToken(baseToken())
			tk.Scope = "finance"
			return tk
		}, "finance", "", "", false},
		{"unsigned", func() interface{} { return baseToken() }, "healthcare", "", "", false},
		{"expired", func() interface{} {
			tk := baseToken()
			tk.ExpiresAt = FormatTimestamp(now.Add(-time.Second))
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"malformed expiry", func() interface{} {
			tk := baseToken()
			tk.ExpiresAt = "tomorrow"
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"timezone-less expiry", func() interface{} {
			tk := baseToken()
			tk.ExpiresAt = "2099-01-01T00:00:00"
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"issued far in the future", func() interface{} {
			tk := baseToken()
			tk.IssuedAt = FormatTimestamp(now.Add(time.Hour))
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"issued within clock skew", func() interface{} {
			tk := baseToken()
			tk.IssuedAt = FormatTimestamp(now.Add(20 * time.Second))
			return signedToken(tk)
		}, "healthcare", "", "", true},
		{"empty scope", func() interface{} {
			tk := baseToken()
			tk.Scope = ""
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"whitespace scope", func() interface{} {
			tk := baseToken()
			tk.Scope = "   "
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"missing issuer", func() interface{} {
			tk := baseToken()
			tk.Issuer = ""
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"unknown basis", func() interface{} {
			tk := baseToken()
			tk.Basis = "because_i_said_so"
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"audience matches", func() interface{} { return signedToken(boundToken()) }, "healthcare", "", testReceiver, true},
		{"audience mismatch", func() interface{} { return signedToken(boundToken()) }, "healthcare", "", "did:ocp:test:other", false},
		{"audience-bound token rejected when no expected audience is given", func() interface{} {
			return signedToken(boundToken())
		}, "healthcare", "", "", false},
		{"audience-bound token via map rejected when no expected audience is given", func() interface{} {
			return tokenMap(boundToken())
		}, "healthcare", "", "", false},
		{"subject-bound token rejected when no expected subject is given", func() interface{} {
			tk := baseToken()
			tk.Subject = "patient-1"
			return signedToken(tk)
		}, "healthcare", "", "", false},
		{"subject-bound token rejected even if audience matches", func() interface{} {
			tk := boundToken()
			tk.Subject = "patient-1"
			return signedToken(tk)
		}, "healthcare", "", testReceiver, false},
		{"subject and audience both match", func() interface{} {
			tk := boundToken()
			tk.Subject = "patient-1"
			return signedToken(tk)
		}, "healthcare", "patient-1", testReceiver, true},
		{"audience not enforced when empty", func() interface{} {
			tk := baseToken()
			tk.Audience = ""
			return signedToken(tk)
		}, "healthcare", "", "", true},
		{"unbound token is valid for any caller audience", func() interface{} {
			tk := baseToken()
			tk.Audience = ""
			return signedToken(tk)
		}, "healthcare", "", testReceiver, true},
		{"subject matches", func() interface{} {
			tk := baseToken()
			tk.Subject = "patient-1"
			return signedToken(tk)
		}, "healthcare", "patient-1", "", true},
		{"subject mismatch", func() interface{} {
			tk := baseToken()
			tk.Subject = "patient-1"
			return signedToken(tk)
		}, "healthcare", "patient-2", "", false},
		{"unbound token is valid for any caller subject", func() interface{} {
			tk := baseToken()
			tk.Audience = ""
			return signedToken(tk)
		}, "healthcare", "patient-2", "", true},
		{"non-token value", func() interface{} { return "not a token" }, "healthcare", "", "", false},
		{"nil value", func() interface{} { return nil }, "healthcare", "", "", false},
		{"nil pointer", func() interface{} { var p *ConsentToken; return p }, "healthcare", "", "", false},
		{"bad field type in map", func() interface{} {
			m := tokenMap(baseToken())
			m["reference"] = 42
			return m
		}, "healthcare", "", "", false},
		{"float subject_count in map", func() interface{} {
			m := tokenMap(baseToken())
			m["subject_count"] = 1.5
			return m
		}, "healthcare", "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cm := newTestCM(t)
			if got := cm.ValidateToken(c.token(), c.domain, c.subject, c.audience); got != c.want {
				t.Fatalf("ValidateToken=%v want %v", got, c.want)
			}
		})
	}
}

func TestConsentValidateForDomain(t *testing.T) {
	cm := newTestCM(t)
	good := tokenMap(boundToken())
	forged := baseToken()
	forged.Signature = "forged"
	tokens := []interface{}{forged.ToMap(), good}
	if !cm.ValidateForDomain(tokens, "healthcare.imaging", "", testReceiver) {
		t.Fatal("one valid token among invalid ones must suffice")
	}
	if cm.ValidateForDomain([]interface{}{forged.ToMap()}, "healthcare", "", "") {
		t.Fatal("only forged tokens must not validate")
	}
	if cm.ValidateForDomain(nil, "healthcare", "", "") {
		t.Fatal("no tokens must not validate")
	}
	if cm.ValidateForDomain(tokens, "  ", "", "") {
		t.Fatal("blank domain must not validate")
	}
}

func TestConsentIssue(t *testing.T) {
	cm := newTestCM(t)
	exp := FormatTimestamp(time.Now().Add(time.Hour))
	tok, err := cm.Issue(ConsentToken{Scope: "legal", Basis: BasisExplicitIndividual, Reference: "r",
		ExpiresAt: exp, Issuer: "did:ocp:test:issuer", Revocable: true}, testSign)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if tok.TokenID == "" || tok.IssuedAt == "" || tok.Signature == "" {
		t.Fatalf("Issue must fill id, issued_at and signature: %+v", tok)
	}
	if !cm.ValidateToken(tok, "legal.litigation", "", "") {
		t.Fatal("freshly issued token must validate")
	}

	bad := []struct {
		name string
		tok  ConsentToken
	}{
		{"bad basis", ConsentToken{Scope: "legal", Basis: "x", ExpiresAt: exp}},
		{"empty scope", ConsentToken{Scope: " ", Basis: BasisPublicInterest, ExpiresAt: exp}},
		{"bad expiry", ConsentToken{Scope: "legal", Basis: BasisPublicInterest, ExpiresAt: "soon"}},
		{"naive expiry", ConsentToken{Scope: "legal", Basis: BasisPublicInterest, ExpiresAt: "2099-01-01T00:00:00"}},
	}
	for _, b := range bad {
		if _, err := cm.Issue(b.tok, testSign); err == nil {
			t.Errorf("%s: Issue must fail", b.name)
		}
	}
}

func TestConsentRevocationByID(t *testing.T) {
	cm := newTestCM(t)
	tok := signedToken(baseToken())
	if !cm.ValidateToken(tok, "healthcare", "", "") {
		t.Fatal("token must validate before revocation")
	}
	cm.Revoke(tok.TokenID)
	if !cm.IsRevoked(tok.TokenID) {
		t.Fatal("IsRevoked must report the revoked id")
	}
	if cm.ValidateToken(tok, "healthcare", "", "") {
		t.Fatal("revoked token must not validate")
	}
}

func TestConsentRevocationByContentHash(t *testing.T) {
	cm := newTestCM(t)
	tok := signedToken(baseToken())
	if err := cm.RevokeToken(tok); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if cm.ValidateToken(tok, "healthcare", "", "") {
		t.Fatal("revoked token must not validate")
	}
	// Forget the id: the content hash alone must still block the token.
	cm.mu.Lock()
	delete(cm.revoked, tok.TokenID)
	cm.mu.Unlock()
	if cm.ValidateToken(tok, "healthcare", "", "") {
		t.Fatal("revocation by content hash must survive loss of the id entry")
	}
	// A different token (different content) is unaffected.
	other := baseToken()
	other.TokenID = "ct-2"
	if !cm.ValidateToken(signedToken(other), "healthcare", "", "") {
		t.Fatal("unrelated token must still validate")
	}
}

func TestConsentRevokeIssuedTokenRevokesHash(t *testing.T) {
	cm := newTestCM(t)
	tok, err := cm.Issue(ConsentToken{Scope: "finance", Basis: BasisLegitimateInterest, Reference: "r",
		ExpiresAt: FormatTimestamp(time.Now().Add(time.Hour)), Issuer: "i", Revocable: true}, testSign)
	if err != nil {
		t.Fatal(err)
	}
	cm.Revoke(tok.TokenID)
	h, err := tok.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	if !cm.isRevokedAny("other-id", h) {
		t.Fatal("revoking an issued token must also revoke its content hash")
	}
}

func TestConsentRevocationChecker(t *testing.T) {
	cm := newTestCM(t)
	cm.SetRevocationChecker(func(tok *ConsentToken) bool { return tok.TokenID == "ct-1" })
	if cm.ValidateToken(signedToken(baseToken()), "healthcare", "", "") {
		t.Fatal("token flagged by the revocation checker must not validate")
	}
	if !cm.IsRevoked("ct-1") {
		t.Fatal("checker revocation must be remembered")
	}
}

func TestConsentVerifierPanicFailsClosed(t *testing.T) {
	cm, err := NewConsentManager(ConsentVerifierFunc(func(*ConsentToken) bool { panic("boom") }))
	if err != nil {
		t.Fatal(err)
	}
	if cm.ValidateToken(signedToken(baseToken()), "healthcare", "", "") {
		t.Fatal("a panicking verifier must fail closed")
	}
}

func TestTokenFromMapDefaultsAndRoundTrip(t *testing.T) {
	m := tokenMap(baseToken())
	delete(m, "revocable")
	tok, err := TokenFromMap(m)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.Revocable {
		t.Fatal("revocable must default to true")
	}
	n := int64(7)
	full := baseToken()
	full.SubjectCount = &n
	full.KValue = &n
	full.Subject = "s"
	back, err := TokenFromMap(tokenMap(full))
	if err != nil {
		t.Fatal(err)
	}
	if back.SubjectCount == nil || *back.SubjectCount != 7 || back.Subject != "s" {
		t.Fatalf("round trip lost data: %+v", back)
	}
}
