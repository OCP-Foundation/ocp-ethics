package ocp

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const consentClockSkew = 60 * time.Second

// ConsentToken is a cryptographically signed consent artifact. Empty optional
// strings are treated as "not set" (and omitted from the signed content).
type ConsentToken struct {
	TokenID            string
	Scope              string
	Basis              string
	Reference          string
	IssuedAt           string
	ExpiresAt          string
	Issuer             string
	SubjectCount       *int64
	AnonymizationMethod string
	KValue             *int64
	GeographicScope    string
	Revocable          bool
	RevocationEndpoint string
	Signature          string
	Subject            string // data subject the consent is about (optional binding)
	Audience           string // agent/node authorised to rely on the token
}

// ConsentVerifier verifies token.Signature over token.SigningBytes() against
// the issuer's key. It is mandatory for a ConsentManager.
type ConsentVerifier interface {
	Verify(token *ConsentToken) bool
}

// ConsentVerifierFunc adapts a function to ConsentVerifier.
type ConsentVerifierFunc func(token *ConsentToken) bool

// Verify implements ConsentVerifier.
func (f ConsentVerifierFunc) Verify(token *ConsentToken) bool { return f(token) }

// TokenFromMap strictly parses a token object. Unknown keys are ignored (and
// therefore not part of the signed content). Revocable defaults to true.
func TokenFromMap(v interface{}) (*ConsentToken, error) {
	m, ok := v.(map[string]interface{})
	if !ok || m == nil {
		return nil, errors.New("token must be an object")
	}
	required := []string{"token_id", "scope", "basis", "issued_at", "expires_at", "issuer", "signature"}
	for _, name := range required {
		s, isStr := m[name].(string)
		if !isStr || strings.Trim(s, tagTrimCutset) == "" {
			return nil, fmt.Errorf("token field %q missing or empty", name)
		}
	}
	strFields := []string{"token_id", "scope", "basis", "reference", "issued_at", "expires_at", "issuer", "signature"}
	for _, name := range strFields {
		if val, present := m[name]; present {
			if _, isStr := val.(string); !isStr {
				return nil, fmt.Errorf("token field %q must be a string", name)
			}
		}
	}
	optFields := []string{"anonymization_method", "geographic_scope", "revocation_endpoint", "subject", "audience"}
	for _, name := range optFields {
		if val := m[name]; val != nil {
			if _, isStr := val.(string); !isStr {
				return nil, fmt.Errorf("token field %q must be a string", name)
			}
		}
	}
	str := func(name string) string {
		s, _ := m[name].(string)
		return s
	}
	t := &ConsentToken{
		TokenID:             str("token_id"),
		Scope:               str("scope"),
		Basis:               str("basis"),
		Reference:           str("reference"),
		IssuedAt:            str("issued_at"),
		ExpiresAt:           str("expires_at"),
		Issuer:              str("issuer"),
		AnonymizationMethod: str("anonymization_method"),
		GeographicScope:     str("geographic_scope"),
		RevocationEndpoint:  str("revocation_endpoint"),
		Signature:           str("signature"),
		Subject:             str("subject"),
		Audience:            str("audience"),
		Revocable:           true,
	}
	for _, name := range []string{"subject_count", "k_value"} {
		val := m[name]
		if val == nil {
			continue
		}
		n, isInt := toInt64(val)
		if !isInt {
			return nil, fmt.Errorf("token field %q must be an integer", name)
		}
		if name == "subject_count" {
			t.SubjectCount = &n
		} else {
			t.KValue = &n
		}
	}
	if val, present := m["revocable"]; present {
		b, isBool := val.(bool)
		if !isBool {
			return nil, errors.New("token field \"revocable\" must be a boolean")
		}
		t.Revocable = b
	}
	return t, nil
}

// ToMap serialises the token (optional fields omitted when unset).
func (t *ConsentToken) ToMap() map[string]interface{} {
	d := map[string]interface{}{
		"token_id":   t.TokenID,
		"scope":      t.Scope,
		"basis":      t.Basis,
		"reference":  t.Reference,
		"issued_at":  t.IssuedAt,
		"expires_at": t.ExpiresAt,
		"issuer":     t.Issuer,
		"revocable":  t.Revocable,
		"signature":  t.Signature,
	}
	if t.SubjectCount != nil {
		d["subject_count"] = *t.SubjectCount
	}
	if t.KValue != nil {
		d["k_value"] = *t.KValue
	}
	optional := map[string]string{
		"anonymization_method": t.AnonymizationMethod,
		"geographic_scope":     t.GeographicScope,
		"revocation_endpoint":  t.RevocationEndpoint,
		"subject":              t.Subject,
		"audience":             t.Audience,
	}
	for k, v := range optional {
		if v != "" {
			d[k] = v
		}
	}
	return d
}

// SigningBytes are the canonical bytes covered by the signature (everything but
// the signature field).
func (t *ConsentToken) SigningBytes() ([]byte, error) {
	d := t.ToMap()
	delete(d, "signature")
	s, err := CanonicalJSON(d)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

// ContentHash is the SHA3-256 of the signed content; it is a revocation key.
func (t *ConsentToken) ContentHash() (string, error) {
	b, err := t.SigningBytes()
	if err != nil {
		return "", err
	}
	return sha3Hex(b), nil
}

// IsExpired is true if the token is expired, or expires_at is missing or
// malformed (fail closed).
func (t *ConsentToken) IsExpired(now time.Time) bool {
	exp, err := ParseTimestamp(t.ExpiresAt)
	if err != nil {
		return true
	}
	return !now.Before(exp)
}

// IssuedInFuture is true if issued_at is malformed or more than 60 s ahead of now.
func (t *ConsentToken) IssuedInFuture(now time.Time) bool {
	iss, err := ParseTimestamp(t.IssuedAt)
	if err != nil {
		return true
	}
	return iss.Sub(now) > consentClockSkew
}

// CoversDomain: scope covers domain iff domain == scope or domain is a dotted
// child of scope. An empty scope or domain never matches.
func (t *ConsentToken) CoversDomain(domain string) bool {
	return DomainMatches(domain, t.Scope)
}

// ConsentManager manages the consent token lifecycle. It is fail closed: a
// verifier is mandatory, so no token can validate without signature checking.
type ConsentManager struct {
	mu                sync.Mutex
	verifier          ConsentVerifier
	revocationChecker func(token *ConsentToken) bool
	issued            map[string]*ConsentToken
	revoked           map[string]struct{}
	revokedHashes     map[string]struct{}
	now               func() time.Time
}

// NewConsentManager requires a non-nil verifier.
func NewConsentManager(verifier ConsentVerifier) (*ConsentManager, error) {
	if verifier == nil {
		return nil, errors.New("consent manager requires a verifier (fail closed)")
	}
	return &ConsentManager{
		verifier:      verifier,
		issued:        map[string]*ConsentToken{},
		revoked:       map[string]struct{}{},
		revokedHashes: map[string]struct{}{},
		now:           time.Now,
	}, nil
}

// SetRevocationChecker installs an optional online revocation check.
func (m *ConsentManager) SetRevocationChecker(f func(token *ConsentToken) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revocationChecker = f
}

// Issue validates and stores a token, filling TokenID and IssuedAt when empty
// and signing it with signer (called with SigningBytes) when non-nil. The caller
// sets Revocable explicitly (the zero value is false).
func (m *ConsentManager) Issue(tok ConsentToken, signer func(data []byte) (string, error)) (*ConsentToken, error) {
	if _, ok := ValidConsentBases[tok.Basis]; !ok {
		return nil, fmt.Errorf("invalid consent basis: %q", tok.Basis)
	}
	if NormalizeTag(tok.Scope) == "" {
		return nil, errors.New("scope must be non-empty")
	}
	if _, err := ParseTimestamp(tok.ExpiresAt); err != nil {
		return nil, fmt.Errorf("expires_at must be an RFC 3339 timestamp with offset: %w", err)
	}
	if tok.TokenID == "" {
		id, err := newUUID()
		if err != nil {
			return nil, err
		}
		tok.TokenID = "ct-" + id
	}
	if tok.IssuedAt == "" {
		tok.IssuedAt = FormatTimestamp(m.now())
	}
	if signer != nil {
		data, err := tok.SigningBytes()
		if err != nil {
			return nil, err
		}
		sig, err := signer(data)
		if err != nil {
			return nil, err
		}
		tok.Signature = sig
	}
	stored := tok
	m.mu.Lock()
	m.issued[stored.TokenID] = &stored
	m.mu.Unlock()
	return &tok, nil
}

func (m *ConsentManager) isRevokedAny(id, hash string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.revoked[id]; ok {
		return true
	}
	_, ok := m.revokedHashes[hash]
	return ok
}

func (m *ConsentManager) addRevoked(id, hash string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[id] = struct{}{}
	if hash != "" {
		m.revokedHashes[hash] = struct{}{}
	}
}

// ValidateToken validates one token (a *ConsentToken, ConsentToken or decoded
// JSON object) for domain. If the token carries an audience or subject the
// matching expected value MUST be supplied and equal, otherwise the token is
// rejected. An unbound token is valid for any caller. It never panics and
// returns false on any problem.
func (m *ConsentManager) ValidateToken(t interface{}, domain, subject, audience string) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
		}
	}()
	var raw map[string]interface{}
	switch x := t.(type) {
	case *ConsentToken:
		if x == nil {
			return false
		}
		raw = x.ToMap()
	case ConsentToken:
		raw = x.ToMap()
	case map[string]interface{}:
		raw = x
	default:
		return false
	}
	token, err := TokenFromMap(raw)
	if err != nil {
		return false
	}
	if _, valid := ValidConsentBases[token.Basis]; !valid {
		return false
	}
	hash, err := token.ContentHash()
	if err != nil {
		return false
	}
	if m.isRevokedAny(token.TokenID, hash) {
		return false
	}
	now := m.now()
	if token.IsExpired(now) || token.IssuedInFuture(now) {
		return false
	}
	if !token.CoversDomain(domain) {
		return false
	}
	// A token bound to an audience/subject is only valid when the caller
	// supplies the SAME expected value (a missing expectation is NOT a
	// wildcard). Unbound tokens are valid for any caller, even when the caller
	// supplies an expected audience/subject (specs/CANONICAL.md; consent.py).
	if token.Audience != "" && audience != token.Audience {
		return false
	}
	if token.Subject != "" && subject != token.Subject {
		return false
	}
	if !m.verifier.Verify(token) {
		return false
	}
	m.mu.Lock()
	checker := m.revocationChecker
	m.mu.Unlock()
	if checker != nil && checker(token) {
		m.addRevoked(token.TokenID, hash)
		return false
	}
	return true
}

// ValidateForDomain reports whether at least one token validly covers domain.
func (m *ConsentManager) ValidateForDomain(tokens []interface{}, domain, subject, audience string) bool {
	if NormalizeTag(domain) == "" {
		return false
	}
	for _, t := range tokens {
		if m.ValidateToken(t, domain, subject, audience) {
			return true
		}
	}
	return false
}

// Revoke revokes by token id; if the token was issued here its content hash is
// revoked as well.
func (m *ConsentManager) Revoke(tokenID string) {
	m.mu.Lock()
	issued := m.issued[tokenID]
	m.mu.Unlock()
	hash := ""
	if issued != nil {
		if h, err := issued.ContentHash(); err == nil {
			hash = h
		}
	}
	m.addRevoked(tokenID, hash)
}

// RevokeToken revokes a presented token by id and by hash of its signed content.
func (m *ConsentManager) RevokeToken(t interface{}) error {
	var raw map[string]interface{}
	switch x := t.(type) {
	case *ConsentToken:
		if x == nil {
			return errors.New("nil token")
		}
		raw = x.ToMap()
	case ConsentToken:
		raw = x.ToMap()
	case map[string]interface{}:
		raw = x
	default:
		return errors.New("token must be an object")
	}
	token, err := TokenFromMap(raw)
	if err != nil {
		return err
	}
	hash, err := token.ContentHash()
	if err != nil {
		return err
	}
	m.addRevoked(token.TokenID, hash)
	return nil
}

// IsRevoked reports whether the token id has been revoked.
func (m *ConsentManager) IsRevoked(tokenID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.revoked[tokenID]
	return ok
}
