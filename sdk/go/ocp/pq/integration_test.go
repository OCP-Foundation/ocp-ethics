//go:build go1.27

package pq

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencognitionprotocol/ocp-protocol/sdk/go/ocp"
)

// Hybrid signing through the REAL ocp components: EAL, consent manager, PUR and the EVL approval gate.

const (
	approverID = "human-1"
	eabID      = "did:ocp:test:eab"
	senderID   = "did:ocp:test:a"
	receiverID = "did:ocp:test:b"
)

type env struct {
	key     *KeyPair
	policy  Policy
	signer  *Signer
	eal     *ocp.EAL
	cm      *ocp.ConsentManager
	pur     *ocp.PUR
	evl     *ocp.EVL
	verifer *Verifier
}

func newEnv(t *testing.T, policy Policy) *env {
	t.Helper()
	key := mustKey(t, 1, 2, MLDSA65)
	signer := NewSigner(key, PhaseHybrid)
	verifier := NewVerifier(key.Public(), policy)
	eal := ocp.NewEAL("did:ocp:test:node", signer, verifier)
	cm, err := ocp.NewConsentManager(verifier.ConsentVerifier())
	if err != nil {
		t.Fatal(err)
	}
	pur := ocp.NewPUR(PURVerifier(policy, map[string][]PublicKey{eabID: {key.Public()}}))
	pur.LoadDefaults()
	evl, err := ocp.NewEVL(pur, cm, eal,
		ocp.WithApprovalVerifier(ApprovalVerifier(policy, map[string]PublicKey{approverID: key.Public()})))
	if err != nil {
		t.Fatal(err)
	}
	return &env{key: key, policy: policy, signer: signer, eal: eal, cm: cm, pur: pur, evl: evl, verifer: verifier}
}

func baseMsg(id, mtype string) map[string]interface{} {
	return map[string]interface{}{
		"message_id":   id,
		"message_type": mtype,
		"sender":       map[string]interface{}{"agent_id": senderID},
		"receiver":     map[string]interface{}{"agent_id": receiverID},
		"payload":      map[string]interface{}{},
		"metadata":     map[string]interface{}{"ethics": map[string]interface{}{}},
	}
}

func physicalTask(id string) map[string]interface{} {
	m := baseMsg(id, "task_request")
	m["metadata"].(map[string]interface{})["tags"] = []interface{}{"robotics"}
	m["payload"].(map[string]interface{})["task"] = "move arm"
	return m
}

func ethicsOf(m map[string]interface{}) map[string]interface{} {
	return m["metadata"].(map[string]interface{})["ethics"].(map[string]interface{})
}

// approval builds an approval bound to BOTH the message id and the task hash, signed by sign.
func approval(t testing.TB, msg map[string]interface{}, sign func([]byte) (string, error), mutate func(map[string]interface{})) map[string]interface{} {
	t.Helper()
	th, err := ocp.TaskHash(msg)
	if err != nil {
		t.Fatal(err)
	}
	a := map[string]interface{}{
		"approver_id": approverID,
		"approved_at": ocp.FormatTimestamp(time.Now()),
		"method":      "mfa",
		"message_id":  msg["message_id"],
		"task_hash":   th,
	}
	if mutate != nil {
		mutate(a)
	}
	resign(t, a, sign)
	return a
}

func resign(t testing.TB, a map[string]interface{}, sign func([]byte) (string, error)) {
	t.Helper()
	data, err := ocp.ApprovalSigningBytes(a)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sign(data)
	if err != nil {
		t.Fatal(err)
	}
	a["signature"] = sig
}

// ----------------------------------------------------------------------------------------- EAL

func TestEALChainIsSignedHybridAndVerifies(t *testing.T) {
	e := newEnv(t, Policy{})
	for _, id := range []string{"m1", "m2", "m3"} {
		if r := e.evl.Validate(baseMsg(id, "knowledge_share")); r.Status != "PASS" {
			t.Fatalf("%s: %+v", id, r)
		}
	}
	entries := e.eal.Entries()
	if len(entries) != 3 {
		t.Fatalf("got %d entries", len(entries))
	}
	for _, en := range entries {
		if !strings.HasPrefix(en.Signature, "{") {
			t.Fatalf("entry not hybrid-signed: %.40s", en.Signature)
		}
		if _, ok := Decode(en.Signature); !ok {
			t.Fatal("signature does not decode")
		}
	}
	if err := e.eal.VerifyChain(); err != nil {
		t.Fatal(err)
	}
}

func TestTamperingAndStrippingInTheLogAreDetected(t *testing.T) {
	e := newEnv(t, Policy{})
	e.evl.Validate(baseMsg("m1", "knowledge_share"))
	e.evl.Validate(baseMsg("m2", "knowledge_share"))
	good := e.eal.Entries()
	if _, err := ocp.VerifyEntries(good, e.verifer, nil); err != nil {
		t.Fatal(err)
	}
	clone := func() []*ocp.EALEntry {
		out := make([]*ocp.EALEntry, len(good))
		for i, en := range good {
			c := *en
			out[i] = &c
		}
		return out
	}
	tampered := clone()
	tampered[0].EVLResult = "REJECT"
	if _, err := ocp.VerifyEntries(tampered, e.verifer, nil); err == nil {
		t.Error("tampered entry not detected")
	}
	stripped := clone()
	stripped[1].Signature = rebuild(t, stripped[1].Signature, map[string]interface{}{"postQuantumSignature": ""})
	if _, err := ocp.VerifyEntries(stripped, e.verifer, nil); err == nil {
		t.Error("PQ-stripped entry not detected")
	}
	unsigned := clone()
	unsigned[1].Signature = ""
	if _, err := ocp.VerifyEntries(unsigned, e.verifer, nil); err == nil {
		t.Error("unsigned entry not detected")
	}
}

// switchSigner signs legacy Ed25519 first, then hybrid, to simulate a node that migrates mid-chain.
type switchSigner struct {
	legacy   atomic.Bool
	edKey    ed25519.PrivateKey
	hybridTo *Signer
}

func (s *switchSigner) Sign(data []byte) (string, error) {
	if s.legacy.Load() {
		return hex.EncodeToString(ed25519.Sign(s.edKey, data)), nil
	}
	return s.hybridTo.Sign(data)
}

func TestMixedLegacyThenHybridChainFollowsThePhasePolicy(t *testing.T) {
	key := mustKey(t, 1, 2, MLDSA65)
	sw := &switchSigner{edKey: ed25519.NewKeyFromSeed(seedFrom(1)), hybridTo: NewSigner(key, PhaseHybrid)}
	sw.legacy.Store(true)
	phase1 := NewVerifier(key.Public(), Policy{})
	eal := ocp.NewEAL("did:ocp:test:node", sw, phase1)
	cm, _ := ocp.NewConsentManager(phase1.ConsentVerifier())
	pur := ocp.NewPUR(nil)
	evl, err := ocp.NewEVL(pur, cm, eal)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		evl.Validate(baseMsg("old"+string(rune('a'+i)), "knowledge_share"))
	}
	sw.legacy.Store(false)
	for i := 0; i < 2; i++ {
		evl.Validate(baseMsg("new"+string(rune('a'+i)), "knowledge_share"))
	}
	entries := eal.Entries()
	var forms []bool
	for _, en := range entries {
		forms = append(forms, strings.HasPrefix(en.Signature, "{"))
	}
	if len(forms) != 4 || forms[0] || forms[1] || !forms[2] || !forms[3] {
		t.Fatalf("unexpected signature forms %v", forms)
	}
	if _, err := ocp.VerifyEntries(entries, phase1, nil); err != nil {
		t.Fatalf("mixed chain must verify at phase 1: %v", err)
	}
	if _, err := ocp.VerifyEntries(entries, NewVerifier(key.Public(), Policy{Phase: PhasePQOnly}), nil); err == nil {
		t.Error("phase 3 must reject legacy entries")
	}
	yes := true
	archive := NewVerifier(key.Public(), Policy{Phase: PhasePQOnly, AcceptLegacyEd25519: &yes})
	if _, err := ocp.VerifyEntries(entries, archive, nil); err != nil {
		t.Errorf("archive verifier must read history at phase 3: %v", err)
	}
}

// -------------------------------------------------------------------------------------- consent

func TestConsentTokensAreSignedAndCheckedHybrid(t *testing.T) {
	e := newEnv(t, Policy{})
	exp := ocp.FormatTimestamp(time.Now().Add(time.Hour))
	tok, err := e.cm.Issue(ocp.ConsentToken{Scope: "healthcare", Basis: ocp.BasisIRBApproval, Reference: "r",
		ExpiresAt: exp, Issuer: "did:ocp:test:irb", Revocable: true}, e.signer.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.Signature, "{") {
		t.Fatal("token not hybrid-signed")
	}
	if !e.cm.ValidateToken(tok, "healthcare", "", "") {
		t.Fatal("a freshly issued token must validate")
	}
	forged := *tok
	forged.Scope = "finance"
	if e.cm.ValidateToken(&forged, "finance", "", "") {
		t.Error("scope changed after signing was accepted")
	}
	stranger, _ := GenerateKeyPair(MLDSA65)
	other := &ocp.ConsentToken{Scope: "healthcare", Basis: ocp.BasisIRBApproval, Reference: "r", ExpiresAt: exp,
		Issuer: "did:ocp:test:irb", Revocable: true, TokenID: "tok-x", IssuedAt: ocp.FormatTimestamp(time.Now())}
	data, _ := other.SigningBytes()
	other.Signature, _ = NewSigner(stranger, PhaseHybrid).Sign(data)
	if e.cm.ValidateToken(other, "healthcare", "", "") {
		t.Error("a token signed by a stranger was accepted")
	}
}

// -------------------------------------------------------------------------------------------- PUR

func pattern(id string, version int) *ocp.ProhibitedUsePattern {
	return &ocp.ProhibitedUsePattern{PURID: id, Version: version, Category: "test", EVLCode: ocp.EVL006,
		Description: "test pattern", Severity: "block", IssuedBy: eabID,
		Pattern: map[string]interface{}{"type": "lethal_capability_check", "capabilities": []string{"cap:custom:*:testcap"}}}
}

func signPattern(t *testing.T, p *ocp.ProhibitedUsePattern, s *Signer) *ocp.ProhibitedUsePattern {
	t.Helper()
	b, err := p.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	if p.Signature, err = s.Sign(b); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPURUpdatesAcceptOnlyTheIssuersHybridSignature(t *testing.T) {
	e := newEnv(t, Policy{})
	if err := e.pur.Update(pattern("pur-100", 1)); err == nil {
		t.Error("unsigned update accepted")
	}
	if err := e.pur.Update(signPattern(t, pattern("pur-100", 1), e.signer)); err != nil {
		t.Fatalf("valid hybrid-signed update refused: %v", err)
	}
	if err := e.pur.Update(signPattern(t, pattern("pur-100", 1), e.signer)); err == nil {
		t.Error("replay of the same version accepted")
	}
	tampered := signPattern(t, pattern("pur-101", 1), e.signer)
	tampered.Description = "weakened"
	if err := e.pur.Update(tampered); err == nil {
		t.Error("pattern changed after signing accepted")
	}
	stranger := pattern("pur-102", 1)
	stranger.IssuedBy = "did:ocp:test:unknown"
	if err := e.pur.Update(signPattern(t, stranger, e.signer)); err == nil {
		t.Error("issuer without a registered key accepted")
	}
	rogue, _ := GenerateKeyPair(MLDSA65)
	if err := e.pur.Update(signPattern(t, pattern("pur-103", 1), NewSigner(rogue, PhaseHybrid))); err == nil {
		t.Error("update signed by a different key accepted")
	}
}

func TestPURIssuerKeyRotationIsAnExplicitKeyList(t *testing.T) {
	oldK, newK := mustKey(t, 10, 11, MLDSA65), mustKey(t, 12, 13, MLDSA65)
	both := PURVerifier(Policy{}, map[string][]PublicKey{eabID: {oldK.Public(), newK.Public()}})
	onlyNew := PURVerifier(Policy{}, map[string][]PublicKey{eabID: {newK.Public()}})
	data := []byte("pattern bytes")
	sOld, _ := NewSigner(oldK, PhaseHybrid).Sign(data)
	sNew, _ := NewSigner(newK, PhaseHybrid).Sign(data)
	if !both.Verify(eabID, data, sOld) || !both.Verify(eabID, data, sNew) {
		t.Error("both listed keys must verify")
	}
	if onlyNew.Verify(eabID, data, sOld) {
		t.Error("a retired key removed from the list must stop verifying")
	}
	if !onlyNew.Verify(eabID, data, sNew) || onlyNew.Verify("nobody", data, sNew) {
		t.Error("new key must verify; unknown issuer must not")
	}
}

// ----------------------------------------------------------------------------------- approvals

func TestPhysicalTaskWithAHybridSignedApprovalPasses(t *testing.T) {
	e := newEnv(t, Policy{})
	m := physicalTask("t1")
	ethicsOf(m)["human_approval"] = approval(t, m, e.signer.Sign, nil)
	if r := e.evl.Validate(m); r.Status != "PASS" {
		t.Fatalf("%+v", r)
	}
	if err := e.eal.VerifyChain(); err != nil {
		t.Fatal(err)
	}
}

func TestBadApprovalsAreRejected(t *testing.T) {
	e := newEnv(t, Policy{})
	cases := map[string]func(map[string]interface{}) map[string]interface{}{
		"forged legacy-form signature": func(a map[string]interface{}) map[string]interface{} {
			a["signature"] = strings.Repeat("00", 64)
			return a
		},
		"PQ half stripped": func(a map[string]interface{}) map[string]interface{} {
			a["signature"] = rebuild(t, a["signature"].(string), map[string]interface{}{"postQuantumSignature": ""})
			return a
		},
		"approver changed after signing": func(a map[string]interface{}) map[string]interface{} {
			a["approver_id"] = "human-2"
			return a
		},
		"signed by a different key": func(a map[string]interface{}) map[string]interface{} {
			rogue, _ := GenerateKeyPair(MLDSA65)
			resign(t, a, NewSigner(rogue, PhaseHybrid).Sign)
			return a
		},
	}
	for name, mutate := range cases {
		m := physicalTask("bad-" + strings.ReplaceAll(name, " ", "-"))
		ethicsOf(m)["human_approval"] = mutate(approval(t, m, e.signer.Sign, nil))
		r := e.evl.Validate(m)
		if r.Status != "REJECT" || r.Code != ocp.EVL008 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestReSigningAnApprovalIsStillAReplay(t *testing.T) {
	// Hedged ML-DSA signing is randomised: the same approval signed twice has two different valid signatures.
	// The replay cache keys on the signed bytes, not the signature, so it must still trip.
	e := newEnv(t, Policy{})
	m := physicalTask("rp1")
	first := approval(t, m, e.signer.Sign, nil)
	ethicsOf(m)["human_approval"] = first
	if r := e.evl.Validate(m); r.Status != "PASS" {
		t.Fatalf("first use must pass: %+v", r)
	}
	again := map[string]interface{}{}
	for k, v := range first {
		again[k] = v
	}
	resign(t, again, e.signer.Sign)
	if again["signature"] == first["signature"] {
		t.Fatal("randomised signing produced an identical signature")
	}
	m2 := physicalTask("rp1")
	ethicsOf(m2)["human_approval"] = again
	r := e.evl.Validate(m2)
	if r.Status != "REJECT" || r.Code != ocp.EVL008 || !strings.Contains(r.Reason, "replay") {
		t.Fatalf("a re-signed approval must be refused as a replay: %+v", r)
	}
}

func TestPhaseThreeRefusesALegacyEd25519Approval(t *testing.T) {
	legacy := func(data []byte) (string, error) {
		return hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seedFrom(1)), data)), nil
	}
	p1 := newEnv(t, Policy{})
	m := physicalTask("lg1")
	ethicsOf(m)["human_approval"] = approval(t, m, legacy, nil)
	if r := p1.evl.Validate(m); r.Status != "PASS" {
		t.Fatalf("legacy approval must be accepted while migrating: %+v", r)
	}
	p3 := newEnv(t, Policy{Phase: PhasePQOnly})
	m = physicalTask("lg2")
	ethicsOf(m)["human_approval"] = approval(t, m, legacy, nil)
	if r := p3.evl.Validate(m); r.Status != "REJECT" || r.Code != ocp.EVL008 {
		t.Fatalf("phase 3 must reject a legacy-form approval: %+v", r)
	}
}

func TestApprovalVerifierBindsTheSignatureToTheNamedApprover(t *testing.T) {
	k1, k2 := mustKey(t, 30, 31, MLDSA65), mustKey(t, 32, 33, MLDSA65)
	v := ApprovalVerifier(Policy{}, map[string]PublicKey{"op-1": k1.Public(), "op-2": k2.Public()})
	data := []byte(`{"approved_at":"2026-01-01T00:00:00Z","approver_id":"op-1","message_id":"m","task_hash":"t"}`)
	sig, _ := NewSigner(k1, PhaseHybrid).Sign(data)
	if !v.Verify(data, sig, "op-1") {
		t.Error("valid approval rejected")
	}
	if v.Verify(data, sig, "op-2") {
		t.Error("signed bytes name op-1, so op-2 must not be able to claim them")
	}
	other, _ := NewSigner(k2, PhaseHybrid).Sign(data)
	if v.Verify(data, other, "op-1") {
		t.Error("wrong key accepted")
	}
	for _, bad := range []string{"not json", "{}", "[]", "null", `{"approver_id":5}`} {
		s, _ := NewSigner(k1, PhaseHybrid).Sign([]byte(bad))
		if v.Verify([]byte(bad), s, "op-1") {
			t.Errorf("accepted malformed signed bytes %q", bad)
		}
	}
}
