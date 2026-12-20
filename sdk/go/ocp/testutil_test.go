package ocp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"testing"
	"time"
)

// Test-only HMAC "signatures". Real deployments inject Ed25519 (or similar)
// signers/verifiers through the interfaces; the library has no crypto of its own
// beyond SHA3-256.

var testKey = []byte("ocp-test-key")

const (
	testSender   = "did:ocp:test:a"
	testReceiver = "did:ocp:test:b"
	testApprover = "human-1"
)

var timestampRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)

func testMAC(data []byte) string {
	h := hmac.New(sha256.New, testKey)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func testSign(data []byte) (string, error) { return testMAC(data), nil }

func testVerify(data []byte, sig string) bool {
	return hmac.Equal([]byte(sig), []byte(testMAC(data)))
}

var testConsentVerifier = ConsentVerifierFunc(func(t *ConsentToken) bool {
	data, err := t.SigningBytes()
	if err != nil {
		return false
	}
	return testVerify(data, t.Signature)
})

var testApprovalVerifier = ApprovalVerifierFunc(func(data []byte, sig, approver string) bool {
	return approver == testApprover && testVerify(data, sig)
})

var testPURVerifier = PURVerifierFunc(func(issuedBy string, data []byte, sig string) bool {
	return issuedBy == "did:ocp:test:eab" && testVerify(data, sig)
})

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type testEnv struct {
	evl *EVL
	eal *EAL
	cm  *ConsentManager
	pur *PUR
}

func newTestEnv(t *testing.T, opts ...EVLOption) *testEnv {
	t.Helper()
	return newTestEnvWith(t, true, opts...)
}

func newTestEnvWith(t *testing.T, withApproval bool, opts ...EVLOption) *testEnv {
	t.Helper()
	cm, err := NewConsentManager(testConsentVerifier)
	if err != nil {
		t.Fatalf("NewConsentManager: %v", err)
	}
	pur := NewPUR(testPURVerifier)
	pur.LoadDefaults()
	eal := NewEAL("did:ocp:test:node", EALSignerFunc(testSign), EALVerifierFunc(testVerify))
	all := []EVLOption{}
	if withApproval {
		all = append(all, WithApprovalVerifier(testApprovalVerifier))
	}
	all = append(all, opts...)
	evl, err := NewEVL(pur, cm, eal, all...)
	if err != nil {
		t.Fatalf("NewEVL: %v", err)
	}
	return &testEnv{evl: evl, eal: eal, cm: cm, pur: pur}
}

func baseMsg(id, mtype string) map[string]interface{} {
	return map[string]interface{}{
		"message_id":   id,
		"message_type": mtype,
		"sender":       map[string]interface{}{"agent_id": testSender},
		"receiver":     map[string]interface{}{"agent_id": testReceiver},
		"payload":      map[string]interface{}{},
		"metadata":     map[string]interface{}{"ethics": map[string]interface{}{}},
	}
}

func msgMeta(m map[string]interface{}) map[string]interface{} {
	return m["metadata"].(map[string]interface{})
}

func msgEthics(m map[string]interface{}) map[string]interface{} {
	return msgMeta(m)["ethics"].(map[string]interface{})
}

func msgPayload(m map[string]interface{}) map[string]interface{} {
	return m["payload"].(map[string]interface{})
}

func toIface(items []string) []interface{} {
	out := make([]interface{}, 0, len(items))
	for _, s := range items {
		out = append(out, s)
	}
	return out
}

func withTags(m map[string]interface{}, tags ...string) map[string]interface{} {
	msgMeta(m)["tags"] = toIface(tags)
	return m
}

func withSenderCaps(m map[string]interface{}, caps ...string) map[string]interface{} {
	m["sender"].(map[string]interface{})["capabilities"] = toIface(caps)
	return m
}

func baseToken() ConsentToken {
	now := time.Now()
	return ConsentToken{
		TokenID:   "ct-1",
		Scope:     "healthcare",
		Basis:     BasisIRBApproval,
		Reference: "irb-1",
		IssuedAt:  FormatTimestamp(now.Add(-time.Minute)),
		ExpiresAt: FormatTimestamp(now.Add(time.Hour)),
		Issuer:    "did:ocp:test:issuer",
		Revocable: true,
	}
}

// boundToken is baseToken bound to testReceiver as audience.
func boundToken() ConsentToken {
	tk := baseToken()
	tk.Audience = testReceiver
	return tk
}

func signedToken(tok ConsentToken) ConsentToken {
	b, err := tok.SigningBytes()
	if err != nil {
		panic(err)
	}
	tok.Signature = testMAC(b)
	return tok
}

func tokenMap(tok ConsentToken) map[string]interface{} {
	s := signedToken(tok)
	return s.ToMap()
}

var errTest = errors.New("test error")
