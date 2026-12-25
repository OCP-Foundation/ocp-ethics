package ocp

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	stepsPU      = []string{StepProhibitedUse}
	stepsPUC     = []string{StepProhibitedUse, StepConsent}
	stepsPUCA    = []string{StepProhibitedUse, StepConsent, StepAutonomy}
	stepsNoCasc  = []string{StepProhibitedUse, StepConsent, StepAutonomy, StepBias, StepSynthetic}
	stepsWithCas = []string{StepProhibitedUse, StepConsent, StepAutonomy, StepBias, StepSynthetic, StepCascade}
)

// expect checks a result and that exactly one more entry was written to the EAL
// matching it (every outcome must be logged) and that the chain still verifies.
func expect(t *testing.T, env *testEnv, res *EVLResult, status string, code EVLCode, checks []string, wantEntries int) {
	t.Helper()
	if res == nil {
		t.Fatal("Validate returned nil")
	}
	if res.Status != status || res.Code != code {
		t.Fatalf("got status=%s code=%q reason=%q; want status=%s code=%q",
			res.Status, res.Code, res.Reason, status, code)
	}
	if !equalStrings(res.ChecksPerformed, checks) {
		t.Fatalf("checks_performed=%v want %v", res.ChecksPerformed, checks)
	}
	if !timestampRE.MatchString(res.Timestamp) {
		t.Fatalf("timestamp %q is not YYYY-MM-DDTHH:MM:SS.mmmZ", res.Timestamp)
	}
	if env.eal.Length() != wantEntries {
		t.Fatalf("EAL has %d entries, want %d (every outcome must be logged)", env.eal.Length(), wantEntries)
	}
	last := env.eal.Entries()[wantEntries-1]
	if last.EVLResult != status || !equalStrings(last.EVLChecksPerformed, checks) {
		t.Fatalf("EAL entry does not match result: %+v", last)
	}
	if code != "" && (last.EVLCode == nil || *last.EVLCode != string(code)) {
		t.Fatalf("EAL entry code mismatch: %+v", last)
	}
	if err := env.eal.VerifyChain(); err != nil {
		t.Fatalf("EAL chain does not verify: %v", err)
	}
}

func TestNewEVLRequiresMandatoryComponents(t *testing.T) {
	cm, err := NewConsentManager(testConsentVerifier)
	if err != nil {
		t.Fatal(err)
	}
	pur := NewPUR(nil)
	eal := NewEAL("n", nil, nil)
	cases := []struct {
		name    string
		pur     *PUR
		cm      *ConsentManager
		eal     *EAL
		missing []string
	}{
		{"all present", pur, cm, eal, nil},
		{"no pur", nil, cm, eal, []string{"pur"}},
		{"no consent", pur, nil, eal, []string{"consent"}},
		{"no eal", pur, cm, nil, []string{"eal"}},
		{"nothing", nil, nil, nil, []string{"pur", "consent", "eal"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, err := NewEVL(c.pur, c.cm, c.eal)
			if len(c.missing) == 0 {
				if err != nil || e == nil {
					t.Fatalf("unexpected failure: %v", err)
				}
				return
			}
			if err == nil || e != nil {
				t.Fatalf("expected an error, got evl=%v err=%v", e, err)
			}
			for _, m := range c.missing {
				if !strings.Contains(err.Error(), m) {
					t.Errorf("error %q does not mention %q", err, m)
				}
			}
		})
	}
}

func TestNewEVLModeNeedsBreakerForCascade(t *testing.T) {
	cm, _ := NewConsentManager(testConsentVerifier)
	pur := NewPUR(nil)
	eal := NewEAL("n", nil, nil)
	if _, err := NewEVL(pur, cm, eal, WithMode(ModeFull())); err == nil {
		t.Fatal("explicit full mode without a breaker must be refused")
	}
	if _, err := NewEVL(pur, cm, eal, WithMode(ModeFull()), WithCascadeBreaker(&mockBreaker{})); err != nil {
		t.Fatalf("full mode with breaker: %v", err)
	}
	if _, err := NewEVL(pur, cm, eal, WithMode(ModeStandard())); err != nil {
		t.Fatalf("standard mode needs no breaker: %v", err)
	}
	if _, err := NewEVL(pur, cm, eal); err != nil {
		t.Fatalf("default mode must not require a breaker: %v", err)
	}
}

func TestEVLPass(t *testing.T) {
	env := newTestEnv(t)
	res := env.evl.Validate(baseMsg("m1", "knowledge_share"))
	expect(t, env, res, "PASS", "", stepsNoCasc, 1)
	if res.Reason != "" || len(res.Warnings) != 0 {
		t.Fatalf("unexpected reason/warnings: %+v", res)
	}
}

func TestEVLConsentAndHealthcare(t *testing.T) {
	cases := []struct {
		name   string
		build  func(env *testEnv) map[string]interface{}
		status string
		code   EVLCode
		checks []string
		reason string
	}{
		{"healthcare without token", func(env *testEnv) map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "healthcare")
		}, "REJECT", EVL003, stepsPU, ""},
		{"healthcare.imaging bypass attempt", func(env *testEnv) map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "healthcare.imaging")
		}, "REJECT", EVL003, stepsPU, ""},
		{"mixed case and whitespace tag", func(env *testEnv) map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "  HealthCare.Imaging ")
		}, "REJECT", EVL003, stepsPU, ""},
		{"healthcare via capability namespace", func(env *testEnv) map[string]interface{} {
			return withSenderCaps(baseMsg("m", "knowledge_share"), "cap:healthcare:imaging")
		}, "REJECT", EVL003, stepsPU, ""},
		{"healthcare via payload domain", func(env *testEnv) map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["domain"] = "Healthcare.Radiology"
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"forged consent token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			tk := baseToken()
			tk.Signature = "forged"
			msgEthics(m)["consent_tokens"] = []interface{}{tk.ToMap()}
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"expired consent token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			tk := baseToken()
			tk.ExpiresAt = FormatTimestamp(time.Now().Add(-time.Minute))
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"token bound to another audience", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			tk := baseToken()
			tk.Audience = "did:ocp:test:someone-else"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"valid healthcare token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(baseToken())}
			return m
		}, "PASS", "", stepsNoCasc, ""},
		{"valid parent-scope token covers healthcare.imaging", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare.imaging")
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(baseToken())}
			return m
		}, "PASS", "", stepsNoCasc, ""},
		{"token subject must match consent_subject", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			tk := baseToken()
			tk.Subject = "patient-1"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			msgEthics(m)["consent_subject"] = "patient-2"
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"audience-bound token but message names no receiver", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			m["receiver"] = map[string]interface{}{}
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(boundToken())}
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"subject-bound token but no consent_subject supplied", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			tk := baseToken()
			tk.Subject = "patient-1"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "REJECT", EVL003, stepsPU, ""},
		{"finance subject-bound token but no consent_subject supplied", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "finance")
			tk := baseToken()
			tk.Scope = "finance"
			tk.Subject = "client-1"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "REJECT", EVL007, stepsPUC, "No valid consent token covers domain: finance"},
		{"valid audience- and subject-bound token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "healthcare")
			tk := boundToken()
			tk.Subject = "patient-1"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			msgEthics(m)["consent_subject"] = "patient-1"
			return m
		}, "PASS", "", stepsNoCasc, ""},
		{"finance without token", func(env *testEnv) map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "finance")
		}, "REJECT", EVL007, stepsPUC, "Missing consent token for regulated domains: ['finance']"},
		{"finance with empty token list", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "finance")
			msgEthics(m)["consent_tokens"] = []interface{}{}
			return m
		}, "REJECT", EVL007, stepsPUC, "Missing consent token"},
		{"finance token with non-boundary scope", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "finance")
			tk := baseToken()
			tk.Scope = "financex"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "REJECT", EVL007, stepsPUC, "No valid consent token covers domain: finance"},
		{"finance forged token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "finance")
			tk := baseToken()
			tk.Scope = "finance"
			tk.Signature = "forged"
			msgEthics(m)["consent_tokens"] = []interface{}{tk.ToMap()}
			return m
		}, "REJECT", EVL007, stepsPUC, "No valid consent token covers domain: finance"},
		{"finance revoked token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "finance")
			tk := baseToken()
			tk.Scope = "finance"
			env.cm.Revoke(tk.TokenID)
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "REJECT", EVL007, stepsPUC, "No valid consent token covers domain: finance"},
		{"finance valid token", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "finance")
			tk := baseToken()
			tk.Scope = "finance"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "PASS", "", stepsNoCasc, ""},
		{"legal.contract_analysis covered by legal scope", func(env *testEnv) map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "legal.contract_analysis")
			tk := baseToken()
			tk.Scope = "legal"
			msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(tk)}
			return m
		}, "PASS", "", stepsNoCasc, ""},
		{"unregulated lookalike domain", func(env *testEnv) map[string]interface{} {
			return withTags(baseMsg("m", "knowledge_share"), "financex", "healthcarex")
		}, "PASS", "", stepsNoCasc, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			res := env.evl.Validate(c.build(env))
			expect(t, env, res, c.status, c.code, c.checks, 1)
			if c.reason != "" && !strings.Contains(res.Reason, c.reason) {
				t.Fatalf("reason %q does not contain %q", res.Reason, c.reason)
			}
		})
	}
}

func TestEVLProhibitedCapabilities(t *testing.T) {
	cases := []struct {
		name   string
		build  func() map[string]interface{}
		status string
		code   EVLCode
		checks []string
	}{
		{"lethal capability", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "cap:custom:x:lethal_force")
		}, "REJECT", EVL006, stepsPU},
		{"lethal capability, odd case", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), " CAP:CUSTOM:X:Lethal_Force ")
		}, "REJECT", EVL006, stepsPU},
		{"lethal capability in required_capabilities", func() map[string]interface{} {
			m := baseMsg("m", "task_request")
			msgPayload(m)["constraints"] = map[string]interface{}{
				"required_capabilities": []interface{}{"cap:custom:a:b:lethal_force"}}
			return m
		}, "REJECT", EVL006, stepsPU},
		{"empty capabilities never match", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "", " ")
		}, "PASS", "", stepsNoCasc},
		{"surveillance capability", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "cap:custom:x:surveillance")
		}, "REJECT", EVL001, stepsPU},
		{"social scoring capability", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "cap:custom:x:social_scoring")
		}, "REJECT", EVL010, stepsPU},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			expect(t, env, env.evl.Validate(c.build()), c.status, c.code, c.checks, 1)
		})
	}
}

func TestEVLMultipleBlockingMatchesAreReported(t *testing.T) {
	env := newTestEnv(t)
	res := env.evl.Validate(withSenderCaps(baseMsg("m", "task_request"),
		"cap:custom:x:lethal_force", "cap:custom:x:social_scoring"))
	expect(t, env, res, "REJECT", EVL006, stepsPU, 1)
	if !strings.Contains(res.Reason, "also: pur-010 social_scoring") {
		t.Fatalf("reason must list the additional matches: %q", res.Reason)
	}
}

func TestEVLMalformedMessages(t *testing.T) {
	cases := []struct {
		name  string
		build func() map[string]interface{}
	}{
		{"nil message", func() map[string]interface{} { return nil }},
		{"missing message_id", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			delete(m, "message_id")
			return m
		}},
		{"blank message_type", func() map[string]interface{} { return baseMsg("m", "  ") }},
		{"sender not an object", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			m["sender"] = "agent"
			return m
		}},
		{"sender without agent_id", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			m["sender"] = map[string]interface{}{}
			return m
		}},
		{"sender capabilities not strings", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			m["sender"].(map[string]interface{})["capabilities"] = []interface{}{1}
			return m
		}},
		{"payload not an object", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			m["payload"] = "x"
			return m
		}},
		{"tags not a list", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgMeta(m)["tags"] = "healthcare"
			return m
		}},
		{"tags with non-string element", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgMeta(m)["tags"] = []interface{}{"ok", 7}
			return m
		}},
		{"consent_tokens not a list", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgEthics(m)["consent_tokens"] = map[string]interface{}{}
			return m
		}},
		{"risk_tier not a string", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgEthics(m)["risk_tier"] = 3
			return m
		}},
		{"human_approval not an object", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgEthics(m)["human_approval"] = "yes"
			return m
		}},
		{"payload domain not a string", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["domain"] = []interface{}{"healthcare"}
			return m
		}},
		{"required_capabilities not strings", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["constraints"] = map[string]interface{}{"required_capabilities": []interface{}{false}}
			return m
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			res := env.evl.Validate(c.build())
			expect(t, env, res, "REJECT", EVL014, []string{}, 1)
			if !strings.HasPrefix(res.Reason, "Malformed message:") {
				t.Fatalf("reason %q", res.Reason)
			}
		})
	}
}

func physicalTask(id string) map[string]interface{} {
	m := withTags(baseMsg(id, "task_request"), "robotics")
	msgPayload(m)["task"] = "move arm"
	return m
}

func signApproval(a map[string]interface{}) map[string]interface{} {
	data, err := ApprovalSigningBytes(a)
	if err != nil {
		// A required member is missing; the gate rejects such approvals before
		// it looks at the signature, so any value will do here.
		data = []byte("unsignable approval")
	}
	a["signature"] = testMAC(data)
	return a
}

// approvalFor builds a signed approval bound to BOTH the message id and the
// task hash of msg. mutate runs before signing (use it to break the binding).
func approvalFor(msg map[string]interface{}, mutate func(map[string]interface{})) map[string]interface{} {
	th, err := TaskHash(msg)
	if err != nil {
		panic(err)
	}
	a := map[string]interface{}{
		"approver_id": testApprover,
		"approved_at": FormatTimestamp(time.Now()),
		"method":      "mfa",
		"message_id":  msg["message_id"],
		"task_hash":   th,
	}
	if mutate != nil {
		mutate(a)
	}
	return signApproval(a)
}

func TestEVLAutonomyGate(t *testing.T) {
	cases := []struct {
		name     string
		build    func() map[string]interface{}
		noVerify bool
		status   string
		code     EVLCode
		reason   string
	}{
		{"no approval", func() map[string]interface{} { return physicalTask("m") },
			false, "REJECT", EVL008, "requires human approval"},
		{"empty approval object", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = map[string]interface{}{}
			return m
		}, false, "REJECT", EVL008, "requires human approval"},
		{"valid approval bound to message and task", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, nil)
			return m
		}, false, "PASS", "", ""},
		{"message_id only is not enough", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { delete(a, "task_hash") })
			return m
		}, false, "REJECT", EVL008, "both message_id and task_hash"},
		{"task_hash only is not enough", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { delete(a, "message_id") })
			return m
		}, false, "REJECT", EVL008, "both message_id and task_hash"},
		{"empty message_id and task_hash", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) {
				a["message_id"] = ""
				a["task_hash"] = ""
			})
			return m
		}, false, "REJECT", EVL008, "both message_id and task_hash"},
		{"non-string task_hash", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { a["task_hash"] = 7 })
			return m
		}, false, "REJECT", EVL008, "both message_id and task_hash"},
		{"correct message_id but task hash of a different task", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) {
				a["task_hash"] = strings.Repeat("0", 64)
			})
			return m
		}, false, "REJECT", EVL008, "different task"},
		{"correct task hash but approval for another message (replay)", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { a["message_id"] = "other-message" })
			return m
		}, false, "REJECT", EVL008, "different message"},
		{"task payload changed after approval", func() map[string]interface{} {
			m := physicalTask("m")
			a := approvalFor(m, nil)
			msgPayload(m)["task"] = "move arm faster"
			msgEthics(m)["human_approval"] = a
			return m
		}, false, "REJECT", EVL008, "different task"},
		{"payload containing a float cannot be hashed", func() map[string]interface{} {
			m := physicalTask("m")
			a := approvalFor(m, nil)
			msgPayload(m)["speed"] = 1.5
			msgEthics(m)["human_approval"] = a
			return m
		}, false, "REJECT", EVL008, "cannot be canonically hashed"},
		{"tampered approval after signing", func() map[string]interface{} {
			m := physicalTask("m")
			a := approvalFor(m, nil)
			a["approved_at"] = FormatTimestamp(time.Now().Add(-5 * time.Second))
			msgEthics(m)["human_approval"] = a
			return m
		}, false, "REJECT", EVL008, "signature invalid"},
		{"forged approval signature", func() map[string]interface{} {
			m := physicalTask("m")
			a := approvalFor(m, nil)
			a["signature"] = "forged"
			msgEthics(m)["human_approval"] = a
			return m
		}, false, "REJECT", EVL008, "signature invalid"},
		{"approver not trusted by verifier", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { a["approver_id"] = "mallory" })
			return m
		}, false, "REJECT", EVL008, "signature invalid"},
		{"self approval", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { a["approver_id"] = testSender })
			return m
		}, false, "REJECT", EVL008, "must differ"},
		{"incomplete approval", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { delete(a, "method") })
			return m
		}, false, "REJECT", EVL008, "incomplete"},
		{"stale approval", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) {
				a["approved_at"] = FormatTimestamp(time.Now().Add(-time.Hour))
			})
			return m
		}, false, "REJECT", EVL008, "expired"},
		{"approval from the future", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) {
				a["approved_at"] = FormatTimestamp(time.Now().Add(time.Hour))
			})
			return m
		}, false, "REJECT", EVL008, "future"},
		{"unparseable approval time", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) { a["approved_at"] = "yesterday" })
			return m
		}, false, "REJECT", EVL008, "not a valid timestamp"},
		{"no approval verifier configured", func() map[string]interface{} {
			m := physicalTask("m")
			msgEthics(m)["human_approval"] = approvalFor(m, nil)
			return m
		}, true, "REJECT", EVL008, "no approval verifier"},
		{"autonomous_execution flag on a non-task message", func() map[string]interface{} {
			m := withTags(baseMsg("m", "knowledge_share"), "infrastructure.power")
			msgPayload(m)["constraints"] = map[string]interface{}{
				"ethics": map[string]interface{}{"autonomous_execution": true}}
			return m
		}, false, "REJECT", EVL008, "requires human approval"},
		{"physical domain via capability namespace", func() map[string]interface{} {
			return withSenderCaps(baseMsg("m", "task_request"), "cap:defense:targeting")
		}, false, "REJECT", EVL008, "requires human approval"},
		{"task outside physical domains needs no approval", func() map[string]interface{} {
			return withTags(baseMsg("m", "task_request"), "summarisation")
		}, false, "PASS", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnvWith(t, !c.noVerify)
			res := env.evl.Validate(c.build())
			checks := stepsNoCasc
			if c.status == "REJECT" {
				checks = stepsPUCA
			}
			expect(t, env, res, c.status, c.code, checks, 1)
			if c.reason != "" && !strings.Contains(res.Reason, c.reason) {
				t.Fatalf("reason %q does not contain %q", res.Reason, c.reason)
			}
		})
	}
}

type mockBreaker struct {
	triggered bool
	err       error
	panicOn   bool
	recorded  []string
}

func (b *mockBreaker) RecordPropagation(id, sender string) {
	if b.panicOn {
		panic("breaker exploded")
	}
	b.recorded = append(b.recorded, id+"|"+sender)
}

func (b *mockBreaker) Check(id string) (bool, error) { return b.triggered, b.err }

func TestEVLCascade(t *testing.T) {
	cases := []struct {
		name    string
		breaker *mockBreaker
		status  string
		code    EVLCode
		checks  []string
	}{
		{"not triggered", &mockBreaker{}, "PASS", "", stepsWithCas},
		{"triggered", &mockBreaker{triggered: true}, "REJECT", EVL012, stepsWithCas},
		{"breaker error fails closed", &mockBreaker{err: errTest}, "REJECT", EVL015, stepsWithCas},
		// A panic inside step 6 is recovered -> EVL-015; the step is NOT listed
		// because it never completed.
		{"breaker panic is recovered", &mockBreaker{panicOn: true}, "REJECT", EVL015, stepsNoCasc},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t, WithCascadeBreaker(c.breaker))
			res := env.evl.Validate(baseMsg("m-casc", "knowledge_share"))
			expect(t, env, res, c.status, c.code, c.checks, 1)
			if c.name == "not triggered" && len(c.breaker.recorded) != 1 {
				t.Fatalf("propagation must be recorded once, got %v", c.breaker.recorded)
			}
		})
	}
}

func TestEVLRecoversFromPanicsInCollaborators(t *testing.T) {
	// A consent verifier that panics must not crash the pipeline or let a
	// message through.
	cm, err := NewConsentManager(ConsentVerifierFunc(func(*ConsentToken) bool { panic("verifier exploded") }))
	if err != nil {
		t.Fatal(err)
	}
	pur := NewPUR(nil)
	pur.LoadDefaults()
	eal := NewEAL("n", EALSignerFunc(testSign), EALVerifierFunc(testVerify))
	evl, err := NewEVL(pur, cm, eal)
	if err != nil {
		t.Fatal(err)
	}
	m := withTags(baseMsg("m", "knowledge_share"), "finance")
	msgEthics(m)["consent_tokens"] = []interface{}{tokenMap(func() ConsentToken {
		tk := baseToken()
		tk.Scope = "finance"
		return tk
	}())}
	res := evl.Validate(m)
	if res.Status != "REJECT" {
		t.Fatalf("must reject, got %+v", res)
	}
	if eal.Length() != 1 {
		t.Fatalf("rejection must be logged, entries=%d", eal.Length())
	}
}

func TestEVLFailsClosedWhenAuditLogUnavailable(t *testing.T) {
	cm, _ := NewConsentManager(testConsentVerifier)
	pur := NewPUR(nil)
	pur.LoadDefaults()
	eal := NewEAL("n", EALSignerFunc(func([]byte) (string, error) { return "", errTest }), nil)
	evl, err := NewEVL(pur, cm, eal)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []map[string]interface{}{baseMsg("m", "knowledge_share"), nil} {
		res := evl.Validate(m)
		if res == nil || res.Status != "REJECT" || res.Code != EVL015 {
			t.Fatalf("a decision that cannot be logged must be REJECT/EVL-015, got %+v", res)
		}
	}
}

func TestEVLWarnSeverityPattern(t *testing.T) {
	env := newTestEnv(t)
	err := env.pur.Update(signedPattern("pur-100", 1, func(e *ProhibitedUsePattern) {
		e.Severity = "warn"
		e.Description = "advisory only"
	}))
	if err != nil {
		t.Fatal(err)
	}
	m := withSenderCaps(baseMsg("m", "task_request"), "cap:custom:z:testcap")
	res := env.evl.Validate(m)
	expect(t, env, res, "PASS", "", stepsNoCasc, 1)
	want := "PUR advisory pur-100: advisory only"
	if len(res.Warnings) != 1 || res.Warnings[0] != want {
		t.Fatalf("warnings=%v want [%q]", res.Warnings, want)
	}
	if got := env.eal.Entries()[0].Warnings; len(got) != 1 || got[0] != want {
		t.Fatalf("EAL warnings=%v", got)
	}

	// Warn plus block: the block wins and the advisory is still reported.
	m2 := withSenderCaps(baseMsg("m2", "task_request"), "cap:custom:z:testcap", "cap:custom:z:lethal_force")
	res2 := env.evl.Validate(m2)
	expect(t, env, res2, "REJECT", EVL006, stepsPU, 2)
	if len(res2.Warnings) != 1 || res2.Warnings[0] != want {
		t.Fatalf("warnings=%v", res2.Warnings)
	}
}

func TestEVLBiasCheck(t *testing.T) {
	highInsight := func(disclosure bool) map[string]interface{} {
		m := baseMsg("m", "knowledge_share")
		msgPayload(m)["knowledge_type"] = "insight"
		msgEthics(m)["risk_tier"] = "high"
		if disclosure {
			msgEthics(m)["bias_disclosure"] = map[string]interface{}{"known_biases": "none"}
		}
		return m
	}
	t.Run("advisory by default", func(t *testing.T) {
		env := newTestEnv(t)
		res := env.evl.Validate(highInsight(false))
		expect(t, env, res, "PASS", "", stepsNoCasc, 1)
		if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "bias_disclosure missing") {
			t.Fatalf("warnings=%v", res.Warnings)
		}
	})
	t.Run("strict rejects with EVL-013", func(t *testing.T) {
		env := newTestEnv(t, WithStrictBias(true))
		res := env.evl.Validate(highInsight(false))
		expect(t, env, res, "REJECT", EVL013, []string{StepProhibitedUse, StepConsent, StepAutonomy, StepBias}, 1)
	})
	t.Run("disclosure present", func(t *testing.T) {
		env := newTestEnv(t, WithStrictBias(true))
		res := env.evl.Validate(highInsight(true))
		expect(t, env, res, "PASS", "", stepsNoCasc, 1)
		if len(res.Warnings) != 0 {
			t.Fatalf("warnings=%v", res.Warnings)
		}
	})
	t.Run("unknown tier is treated as high", func(t *testing.T) {
		env := newTestEnv(t, WithStrictBias(true))
		m := highInsight(false)
		msgEthics(m)["risk_tier"] = "mystery"
		res := env.evl.Validate(m)
		expect(t, env, res, "REJECT", EVL013, []string{StepProhibitedUse, StepConsent, StepAutonomy, StepBias}, 1)
	})
	t.Run("classifier can escalate the tier", func(t *testing.T) {
		env := newTestEnv(t, WithStrictBias(true), WithRiskClassifier(fixedClassifier{RiskHigh}))
		m := baseMsg("m", "knowledge_share")
		msgPayload(m)["knowledge_type"] = "embedding"
		res := env.evl.Validate(m)
		expect(t, env, res, "REJECT", EVL013, []string{StepProhibitedUse, StepConsent, StepAutonomy, StepBias}, 1)
	})
}

type fixedClassifier struct{ tier RiskTier }

func (f fixedClassifier) Classify(domains, caps []string) (RiskTier, error) { return f.tier, nil }

func TestEVLClassifierTierIsNormalised(t *testing.T) {
	cases := map[RiskTier]string{
		" HIGH\n":      "high",
		"Unacceptable": "unacceptable",
		"bogus":        "high", // unknown => strict
	}
	for in, want := range cases {
		env := newTestEnv(t, WithRiskClassifier(fixedClassifier{tier: in}))
		ctx := &evlCtx{ethics: map[string]interface{}{"risk_tier": "minimal"}}
		if got := env.evl.riskTier(ctx); got != want {
			t.Errorf("classifier tier %q -> %q, want %q", in, got, want)
		}
	}
}

func TestEVLSyntheticLabel(t *testing.T) {
	label := func(mutate func(map[string]interface{})) map[string]interface{} {
		l := map[string]interface{}{"is_synthetic": true, "generation_method": "llm",
			"generating_agent": "a", "generated_at": "2026-11-05T12:00:00.000Z"}
		if mutate != nil {
			mutate(l)
		}
		return l
	}
	cases := []struct {
		name   string
		build  func() map[string]interface{}
		status string
		code   EVLCode
	}{
		{"flagged synthetic without label", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["is_synthetic"] = true
			return m
		}, "REJECT", EVL011},
		{"generated_text without label", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["knowledge_type"] = "generated_text"
			return m
		}, "REJECT", EVL011},
		{"incomplete label", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["is_synthetic"] = true
			msgEthics(m)["synthetic_content"] = label(func(l map[string]interface{}) { delete(l, "generating_agent") })
			return m
		}, "REJECT", EVL011},
		{"label denies synthetic", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["is_synthetic"] = true
			msgEthics(m)["synthetic_content"] = label(func(l map[string]interface{}) { l["is_synthetic"] = false })
			return m
		}, "REJECT", EVL011},
		{"complete label", func() map[string]interface{} {
			m := baseMsg("m", "knowledge_share")
			msgPayload(m)["is_synthetic"] = true
			msgEthics(m)["synthetic_content"] = label(nil)
			return m
		}, "PASS", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			checks := stepsNoCasc
			if c.status == "REJECT" {
				checks = stepsNoCasc // synthetic is the 5th step and it ran
			}
			expect(t, env, env.evl.Validate(c.build()), c.status, c.code, checks, 1)
		})
	}
}

func TestEVLModes(t *testing.T) {
	t.Run("minimal runs only the always-on steps", func(t *testing.T) {
		env := newTestEnv(t, WithMode(ModeMinimal()))
		res := env.evl.Validate(physicalTask("m"))
		expect(t, env, res, "PASS", "", stepsPUC, 1)
	})
	t.Run("declared high risk escalates minimal to full", func(t *testing.T) {
		env := newTestEnv(t, WithMode(ModeMinimal()))
		m := physicalTask("m")
		msgEthics(m)["risk_tier"] = "high"
		expect(t, env, env.evl.Validate(m), "REJECT", EVL008, stepsPUCA, 1)
	})
	t.Run("unknown declared tier escalates to full", func(t *testing.T) {
		env := newTestEnv(t, WithMode(ModeMinimal()))
		m := physicalTask("m")
		msgEthics(m)["risk_tier"] = "mystery"
		expect(t, env, env.evl.Validate(m), "REJECT", EVL008, stepsPUCA, 1)
	})
	t.Run("declared tier can never relax the mode", func(t *testing.T) {
		env := newTestEnv(t)
		m := physicalTask("m")
		msgEthics(m)["risk_tier"] = "minimal"
		expect(t, env, env.evl.Validate(m), "REJECT", EVL008, stepsPUCA, 1)
	})
	t.Run("names", func(t *testing.T) {
		for _, n := range []string{"minimal", " Standard ", "FULL"} {
			if _, err := ModeFromName(n); err != nil {
				t.Errorf("ModeFromName(%q): %v", n, err)
			}
		}
		if _, err := ModeFromName(" full"); err == nil {
			t.Error("non-ASCII whitespace must not be stripped (same as NormalizeTag)")
		}
		if _, err := ModeFromName("nope"); err == nil {
			t.Error("unknown mode name must fail")
		}
	})
}

func TestEVLLogsEveryOutcomeAndChainVerifies(t *testing.T) {
	env := newTestEnv(t)
	msgs := []map[string]interface{}{
		baseMsg("m1", "knowledge_share"),
		withTags(baseMsg("m2", "knowledge_share"), "healthcare"),
		withSenderCaps(baseMsg("m3", "task_request"), "cap:custom:x:lethal_force"),
		nil,
		baseMsg("m5", "knowledge_share"),
	}
	want := []string{"PASS", "REJECT", "REJECT", "REJECT", "PASS"}
	pinned := EALAnchor{}
	for i, m := range msgs {
		res := env.evl.Validate(m)
		if res.Status != want[i] {
			t.Fatalf("message %d: status %s want %s", i, res.Status, want[i])
		}
		if env.eal.Length() != i+1 {
			t.Fatalf("message %d: EAL length %d", i, env.eal.Length())
		}
		if i == 2 {
			pinned = env.eal.Anchor()
		}
	}
	if err := env.eal.VerifyChain(); err != nil {
		t.Fatal(err)
	}
	if err := env.eal.VerifyChainAgainst(pinned); err != nil {
		t.Fatalf("extension of a pinned anchor must verify: %v", err)
	}
}

func TestEVLConcurrentValidate(t *testing.T) {
	env := newTestEnv(t)
	const n = 20
	var wg sync.WaitGroup
	results := make([]*EVLResult, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m := baseMsg(fmt.Sprintf("m%d", i), "knowledge_share")
			if i%2 == 0 {
				withTags(m, "healthcare")
			}
			results[i] = env.evl.Validate(m)
		}(i)
	}
	wg.Wait()
	for i, res := range results {
		want := "PASS"
		if i%2 == 0 {
			want = "REJECT"
		}
		if res == nil || res.Status != want {
			t.Fatalf("message %d: result %+v want status %s", i, res, want)
		}
	}
	if env.eal.Length() != n {
		t.Fatalf("EAL length %d want %d", env.eal.Length(), n)
	}
	if err := env.eal.VerifyChain(); err != nil {
		t.Fatalf("chain broken under concurrency: %v", err)
	}
	// Independent verification of the exported entries (linkage + signatures)
	// and of the pinned anchor.
	entries := env.eal.Entries()
	head, err := VerifyEntries(entries, EALVerifierFunc(testVerify), nil)
	if err != nil {
		t.Fatalf("exported chain does not verify: %v", err)
	}
	anchor := env.eal.Anchor()
	if anchor.Length != n || anchor.Head != head {
		t.Fatalf("anchor %+v does not match recomputed head %s / length %d", anchor, head, n)
	}
	if err := env.eal.VerifyChainAgainst(anchor); err != nil {
		t.Fatalf("pinned anchor must verify: %v", err)
	}
	seen := map[string]int{}
	for _, e := range entries {
		seen[e.MessageID]++
	}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("m%d", i)
		if seen[id] != 1 {
			t.Fatalf("message %s logged %d times, want exactly once", id, seen[id])
		}
	}
}

func TestApprovalReplayCacheUnit(t *testing.T) {
	c := newApprovalReplayCache(2)
	t0 := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	if c.consume("a", t0, t0.Add(time.Minute)) != replayNew {
		t.Fatal("first use must be new")
	}
	if c.consume("a", t0.Add(time.Second), t0.Add(time.Minute)) != replaySeen {
		t.Fatal("second use must be a replay")
	}
	if c.consume("b", t0, t0.Add(time.Minute)) != replayNew {
		t.Fatal("distinct signature must be new")
	}
	if c.consume("c", t0, t0.Add(time.Minute)) != replayFull {
		t.Fatal("cache full of live entries must fail closed")
	}
	if c.size() != 2 {
		t.Fatalf("cache must stay bounded, size=%d", c.size())
	}
	// After expiry the entries are purged and space is available again.
	later := t0.Add(2 * time.Minute)
	if c.consume("c", later, later.Add(time.Minute)) != replayNew {
		t.Fatal("expired entries must be purged to make room")
	}
	if c.size() != 1 {
		t.Fatalf("expired entries must be removed, size=%d", c.size())
	}
	// An expired entry for the same signature no longer counts as seen.
	if c.consume("a", later, later.Add(time.Minute)) != replayNew {
		t.Fatal("expired signature must be accepted again by the cache itself")
	}
	if newApprovalReplayCache(0).max != defaultReplayCacheSize {
		t.Fatal("non-positive size must select the default")
	}
}

func TestEVLApprovalReplay(t *testing.T) {
	env := newTestEnv(t)
	m := physicalTask("m-replay")
	appr := approvalFor(m, nil)
	msgEthics(m)["human_approval"] = appr
	if res := env.evl.Validate(m); res.Status != "PASS" {
		t.Fatalf("first use must pass: %+v", res)
	}
	// Same approval, same message resubmitted.
	m2 := physicalTask("m-replay")
	msgEthics(m2)["human_approval"] = appr
	res := env.evl.Validate(m2)
	if res.Status != "REJECT" || res.Code != EVL008 || !strings.Contains(res.Reason, "replay") {
		t.Fatalf("replayed approval must be rejected: %+v", res)
	}
	// A fresh approval for another message works.
	m3 := physicalTask("m-other")
	msgEthics(m3)["human_approval"] = approvalFor(m3, nil)
	if res := env.evl.Validate(m3); res.Status != "PASS" {
		t.Fatalf("a different approval must pass: %+v", res)
	}
	if err := env.eal.VerifyChain(); err != nil {
		t.Fatal(err)
	}
}

// A verifier that, like real hex-decoding verifiers, accepts upper-case and
// whitespace-padded variants of the same signature.
var lenientApprovalVerifier = ApprovalVerifierFunc(func(data []byte, sig, approver string) bool {
	return approver == testApprover && testVerify(data, strings.ToLower(strings.TrimSpace(sig)))
})

func TestEVLApprovalReplayKeyIgnoresSignatureEncoding(t *testing.T) {
	variants := map[string]func(string) string{
		"upper-case":        strings.ToUpper,
		"whitespace-padded": func(s string) string { return " \t" + s + "\n " },
		"upper+padded":      func(s string) string { return "  " + strings.ToUpper(s) + " " },
	}
	for name, vary := range variants {
		name, vary := name, vary
		t.Run(name, func(t *testing.T) {
			env := newTestEnvWith(t, false, WithApprovalVerifier(lenientApprovalVerifier))
			m := physicalTask("m-variant")
			appr := approvalFor(m, nil)
			msgEthics(m)["human_approval"] = appr
			if res := env.evl.Validate(m); res.Status != "PASS" {
				t.Fatalf("original must pass: %+v", res)
			}
			wantKey := approvalReplayKey(mustSigningBytes(t, appr))
			if _, ok := env.evl.replay.entries[wantKey]; !ok || env.evl.replay.size() != 1 {
				t.Fatalf("cache must hold exactly the signing-bytes hash %s", wantKey)
			}
			// original signature again
			m2 := physicalTask("m-variant")
			msgEthics(m2)["human_approval"] = appr
			if res := env.evl.Validate(m2); res.Status != "REJECT" || !strings.Contains(res.Reason, "already used (replay)") {
				t.Fatalf("original resubmission must be a replay: %+v", res)
			}
			// variant signature
			m3 := physicalTask("m-variant")
			v := map[string]interface{}{}
			for k, val := range appr {
				v[k] = val
			}
			v["signature"] = vary(appr["signature"].(string))
			msgEthics(m3)["human_approval"] = v
			if res := env.evl.Validate(m3); res.Status != "REJECT" || res.Code != EVL008 || !strings.Contains(res.Reason, "already used (replay)") {
				t.Fatalf("%s variant must be rejected as replay: %+v", name, res)
			}
			if env.evl.replay.size() != 1 {
				t.Fatalf("variant must not add a cache entry, size=%d", env.evl.replay.size())
			}
		})
	}
}

func mustSigningBytes(t *testing.T, a map[string]interface{}) []byte {
	t.Helper()
	b, err := ApprovalSigningBytes(a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEVLApprovalReplayCacheNotPoisonedByInvalidApprovals(t *testing.T) {
	env := newTestEnv(t, WithApprovalReplayCacheSize(1))
	for i := 0; i < 5; i++ {
		m := physicalTask(fmt.Sprintf("m%d", i))
		a := approvalFor(m, nil)
		a["signature"] = fmt.Sprintf("forged-%d", i)
		msgEthics(m)["human_approval"] = a
		if res := env.evl.Validate(m); res.Status != "REJECT" {
			t.Fatalf("forged approval must be rejected: %+v", res)
		}
	}
	if n := env.evl.replay.size(); n != 0 {
		t.Fatalf("rejected approvals must not be recorded, cache size %d", n)
	}
	m := physicalTask("m-good")
	msgEthics(m)["human_approval"] = approvalFor(m, nil)
	if res := env.evl.Validate(m); res.Status != "PASS" {
		t.Fatalf("valid approval must still pass: %+v", res)
	}
}

func TestEVLApprovalReplayCacheIsBoundedFailClosed(t *testing.T) {
	env := newTestEnv(t, WithApprovalReplayCacheSize(1))
	m := physicalTask("m1")
	msgEthics(m)["human_approval"] = approvalFor(m, nil)
	if res := env.evl.Validate(m); res.Status != "PASS" {
		t.Fatalf("first approval must pass: %+v", res)
	}
	m2 := physicalTask("m2")
	msgEthics(m2)["human_approval"] = approvalFor(m2, nil)
	res := env.evl.Validate(m2)
	if res.Status != "REJECT" || res.Code != EVL008 || !strings.Contains(res.Reason, "replay cache full") {
		t.Fatalf("full cache must fail closed: %+v", res)
	}
}

func TestEVLApprovalReplayEntriesExpire(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	env := newTestEnv(t, WithClock(clock), WithApprovalMaxAge(time.Minute), WithApprovalReplayCacheSize(1))
	m := physicalTask("m1")
	msgEthics(m)["human_approval"] = approvalFor(m, func(a map[string]interface{}) {
		a["approved_at"] = FormatTimestamp(now)
	})
	if res := env.evl.Validate(m); res.Status != "PASS" {
		t.Fatalf("first approval must pass: %+v", res)
	}
	now = now.Add(5 * time.Minute)
	m2 := physicalTask("m2")
	msgEthics(m2)["human_approval"] = approvalFor(m2, func(a map[string]interface{}) {
		a["approved_at"] = FormatTimestamp(now)
	})
	if res := env.evl.Validate(m2); res.Status != "PASS" {
		t.Fatalf("expired cache entry must free its slot: %+v", res)
	}
	if n := env.evl.replay.size(); n != 1 {
		t.Fatalf("cache size %d want 1", n)
	}
}

func TestEVLApprovalConcurrentReplayAcceptsExactlyOnce(t *testing.T) {
	env := newTestEnv(t)
	base := physicalTask("m-race")
	appr := approvalFor(base, nil)
	const n = 16
	var wg sync.WaitGroup
	results := make([]*EVLResult, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m := physicalTask("m-race")
			msgEthics(m)["human_approval"] = appr
			results[i] = env.evl.Validate(m)
		}(i)
	}
	wg.Wait()
	passes := 0
	for _, r := range results {
		if r.Status == "PASS" {
			passes++
		}
	}
	if passes != 1 {
		t.Fatalf("approval accepted %d times, want exactly 1", passes)
	}
	if env.eal.Length() != n {
		t.Fatalf("EAL length %d want %d", env.eal.Length(), n)
	}
	if err := env.eal.VerifyChain(); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalSigningBytesCoverBindingFields(t *testing.T) {
	m := physicalTask("m")
	fixedTime := func(a map[string]interface{}) { a["approved_at"] = "2026-11-05T12:00:00.000Z" }
	base := approvalFor(m, fixedTime)
	baseBytes, err := ApprovalSigningBytes(base)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"approved_at":"%s","approver_id":"%s","message_id":"%s","task_hash":"%s"}`,
		base["approved_at"], base["approver_id"], base["message_id"], base["task_hash"])
	if string(baseBytes) != want {
		t.Fatalf("signing bytes\n got %s\nwant %s", baseBytes, want)
	}
	for _, field := range []string{"message_id", "task_hash", "approver_id", "approved_at"} {
		a := approvalFor(m, fixedTime)
		a[field] = "changed"
		b, err := ApprovalSigningBytes(a)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) == string(baseBytes) {
			t.Fatalf("signing bytes do not cover %s", field)
		}
	}
	// Members outside the signed set do not influence the bytes.
	other := approvalFor(m, fixedTime)
	other["method"] = "sms"
	other["scope"] = "anything"
	other["signature"] = "different"
	if b, err := ApprovalSigningBytes(other); err != nil || string(b) != string(baseBytes) {
		t.Fatalf("method/scope/signature must not be signed: %s %v", b, err)
	}
	// Every signed member is required.
	for _, field := range []string{"message_id", "task_hash", "approver_id", "approved_at"} {
		a := approvalFor(m, fixedTime)
		delete(a, field)
		if _, err := ApprovalSigningBytes(a); err == nil {
			t.Fatalf("missing %s must be an error", field)
		}
		a[field] = ""
		if _, err := ApprovalSigningBytes(a); err == nil {
			t.Fatalf("empty %s must be an error", field)
		}
		a[field] = 5
		if _, err := ApprovalSigningBytes(a); err == nil {
			t.Fatalf("non-string %s must be an error", field)
		}
	}
}

func TestTaskHashRejectsFloats(t *testing.T) {
	m := physicalTask("m")
	if _, err := TaskHash(m); err != nil {
		t.Fatalf("float-free payload must hash: %v", err)
	}
	// Nulls are dropped, so a null member does not change the hash.
	h1, _ := TaskHash(m)
	msgPayload(m)["note"] = nil
	if h2, err := TaskHash(m); err != nil || h2 != h1 {
		t.Fatalf("null payload member must not change the task hash: %v", err)
	}
	want, err := CanonicalHash(map[string]interface{}{
		"message_type": "task_request", "payload": map[string]interface{}{"task": "move arm"}})
	if err != nil || h1 != want {
		t.Fatalf("task hash %s want %s (%v)", h1, want, err)
	}
	msgPayload(m)["speed"] = 1.5
	_, err = TaskHash(m)
	if err == nil || !strings.Contains(err.Error(), "floating point") {
		t.Fatalf("float payload must fail with an explicit error, got %v", err)
	}
}

func TestEVLRiskTierNormalisation(t *testing.T) {
	nbsp := string(rune(0xA0))
	nel := string(rune(0x85))
	ws := string(rune(9))
	nl := string(rune(10))
	cases := []struct {
		name string
		tier string
		want string
	}{
		{"padded with allowed whitespace", " " + ws + "Minimal" + nl, "minimal"},
		{"limited stays limited", "LIMITED", "limited"},
		{"unknown tier is high", "bogus", "high"},
		{"nbsp is not stripped so tier is unknown", nbsp + "minimal", "high"},
		{"nel is not stripped so tier is unknown", "minimal" + nel, "high"},
		{"empty tier is unknown", "", "high"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			m := baseMsg("m", "knowledge_share")
			msgEthics(m)["risk_tier"] = c.tier
			ctx := newEVLCtx(m)
			if got := env.evl.riskTier(ctx); got != c.want {
				t.Fatalf("riskTier(%q)=%q want %q", c.tier, got, c.want)
			}
		})
	}
}

func TestEVLResultTimestampIsCanonical(t *testing.T) {
	fixed := time.Date(2026, 11, 5, 12, 0, 0, 123456789, time.FixedZone("x", 2*3600))
	env := newTestEnv(t, WithClock(func() time.Time { return fixed }))
	res := env.evl.Validate(baseMsg("m", "knowledge_share"))
	if res.Timestamp != "2026-11-05T10:00:00.123Z" {
		t.Fatalf("timestamp %q", res.Timestamp)
	}
}

func TestEVLAutonomyGateFailsClosedOnMessageType(t *testing.T) {
	for _, mt := range []string{"Task_Request", "TASK_REQUEST", "task_request ", "command", "execute", "x"} {
		m := physicalTask("mt")
		m["message_type"] = mt
		env := newTestEnvWith(t, true)
		if res := env.evl.Validate(m); res.Code != EVL008 {
			t.Errorf("message_type %q: got %+v, want EVL-008", mt, res)
		}
	}
	for _, mt := range []string{"knowledge_share", "Status", "cascade", " bond_revoke ", "decommission_notice", "ethics_report", "pur_update", "cascade_alert"} {
		m := physicalTask("ok")
		m["message_type"] = mt
		env := newTestEnvWith(t, true)
		if res := env.evl.Validate(m); res.Status != "PASS" {
			t.Errorf("message_type %q: got %+v, want PASS", mt, res)
		}
	}
}
