package ocp

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Step names, in pipeline order.
const (
	StepProhibitedUse = "prohibited_use_scan"
	StepConsent       = "consent_verification"
	StepAutonomy      = "autonomy_gate"
	StepBias          = "bias_check"
	StepSynthetic     = "synthetic_content_check"
	StepCascade       = "cascade_check"
)

var allSteps = []string{StepProhibitedUse, StepConsent, StepAutonomy, StepBias, StepSynthetic, StepCascade}

var requiredApprovalFields = []string{"approver_id", "approved_at", "method", "signature"}

const (
	defaultApprovalMaxAge   = 900 * time.Second
	approvalClockSkew       = 60 * time.Second
	defaultReplayCacheSize  = 10000
	statusPass              = "PASS"
	statusReject            = "REJECT"
	defaultRemediationApprv = "Add a valid human_approval record with MFA signature"
)

var tierRank = map[string]int{"minimal": 0, "limited": 1, "high": 2, "unacceptable": 3}

// EVLResult is the outcome of an EVL validation. Timestamp is
// "YYYY-MM-DDTHH:MM:SS.mmmZ" (specs/CANONICAL.md section 4).
type EVLResult struct {
	Status          string   `json:"status"` // "PASS" or "REJECT"
	ChecksPerformed []string `json:"checks_performed"`
	Code            EVLCode  `json:"code,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	Remediation     string   `json:"remediation,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Timestamp       string   `json:"timestamp"`
}

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

// EVLMode selects the enabled steps. Steps 1 and 2 are always enabled.
type EVLMode struct {
	Name  string
	steps map[string]bool
}

func newMode(name string, enabled ...string) EVLMode {
	m := EVLMode{Name: name, steps: map[string]bool{}}
	for _, s := range enabled {
		m.steps[s] = true
	}
	return m
}

// ModeMinimal enables only the always-on steps.
func ModeMinimal() EVLMode { return newMode("minimal") }

// ModeStandard adds the autonomy gate and bias check.
func ModeStandard() EVLMode { return newMode("standard", StepAutonomy, StepBias) }

// ModeFull enables every step (the cascade step also needs a CascadeBreaker).
func ModeFull() EVLMode { return newMode("full", allSteps...) }

// ModeFromName resolves "minimal", "standard" or "full".
func ModeFromName(name string) (EVLMode, error) {
	switch NormalizeTag(name) {
	case "minimal":
		return ModeMinimal(), nil
	case "standard":
		return ModeStandard(), nil
	case "full":
		return ModeFull(), nil
	}
	return EVLMode{}, fmt.Errorf("unknown EVL mode %q", name)
}

// ModeFromRiskTier maps high/unacceptable to full, limited to standard and
// minimal to minimal; anything else resolves to full.
func ModeFromRiskTier(tier string) EVLMode {
	switch NormalizeTag(tier) {
	case "limited":
		return ModeStandard()
	case "minimal":
		return ModeMinimal()
	}
	return ModeFull()
}

// StepEnabled reports whether a step is enabled.
func (m EVLMode) StepEnabled(step string) bool {
	if step == StepProhibitedUse || step == StepConsent {
		return true
	}
	return m.steps[step]
}

// Merge is the union of enabled steps (escalate, never relax).
func (m EVLMode) Merge(other EVLMode) EVLMode {
	out := EVLMode{Name: m.Name + "+" + other.Name, steps: map[string]bool{}}
	for _, s := range allSteps {
		if m.StepEnabled(s) || other.StepEnabled(s) {
			out.steps[s] = true
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Collaborator interfaces
// ---------------------------------------------------------------------------

// CascadeBreaker records message propagation and reports whether the circuit
// breaker has tripped for a message.
type CascadeBreaker interface {
	RecordPropagation(messageID, sender string)
	Check(messageID string) (bool, error)
}

// RiskClassifier can only escalate the declared risk tier.
type RiskClassifier interface {
	Classify(domains, capabilities []string) (RiskTier, error)
}

// ApprovalVerifier verifies a human approval signature over its canonical
// signing bytes. Without one, every human approval is rejected (fail closed).
type ApprovalVerifier interface {
	Verify(data []byte, signature, approverID string) bool
}

// ApprovalVerifierFunc adapts a function to ApprovalVerifier.
type ApprovalVerifierFunc func(data []byte, signature, approverID string) bool

// Verify implements ApprovalVerifier.
func (f ApprovalVerifierFunc) Verify(data []byte, signature, approverID string) bool {
	return f(data, signature, approverID)
}

// ---------------------------------------------------------------------------
// Approval replay cache
// ---------------------------------------------------------------------------

type replayResult int

const (
	replayNew replayResult = iota
	replaySeen
	replayFull
)

// approvalReplayCache remembers approvals (keyed by the hash of their signing bytes) that were already accepted
// so a captured approval cannot be presented twice. It is bounded (max entries)
// and every entry expires (an approval older than the max age is rejected by
// the freshness check anyway, so forgetting it is safe). When the cache is full
// of unexpired entries it fails closed instead of evicting a live entry.
type approvalReplayCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]time.Time // replay key -> expiry
}

func newApprovalReplayCache(max int) *approvalReplayCache {
	if max <= 0 {
		max = defaultReplayCacheSize
	}
	return &approvalReplayCache{max: max, entries: map[string]time.Time{}}
}

// consume atomically checks and records sig until expiry.
func (c *approvalReplayCache) consume(sig string, now, expiry time.Time) replayResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, found := c.entries[sig]; found {
		if now.Before(exp) {
			return replaySeen
		}
		delete(c.entries, sig)
	}
	if len(c.entries) >= c.max {
		for k, exp := range c.entries {
			if !now.Before(exp) { // expired at exp (Python: exp <= now)
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			return replayFull
		}
	}
	c.entries[sig] = expiry
	return replayNew
}

// seen reports, without recording anything, whether sig is already present and
// unexpired. Expired entries are purged.
func (c *approvalReplayCache) seen(sig string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.entries {
		if !now.Before(exp) { // expired at exp (Python: exp <= now)
			delete(c.entries, k)
		}
	}
	_, found := c.entries[sig]
	return found
}

// approvalReplayKey is the replay-cache key for an approval: the lowercase hex
// SHA3-256 of the approval signing bytes (specs/CANONICAL.md section 9). It is
// deliberately NOT derived from the signature string, because verifiers that
// hex-decode accept upper-case or whitespace-padded variants of one signature.
func approvalReplayKey(signingBytes []byte) string {
	return sha3Hex(signingBytes)
}

func (c *approvalReplayCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// ---------------------------------------------------------------------------
// EVL
// ---------------------------------------------------------------------------

// EVL is the Ethics Validation Layer: a 6-step fail-closed pipeline.
type EVL struct {
	pur            *PUR
	consent        *ConsentManager
	eal            *EAL
	cascade        CascadeBreaker
	classifier     RiskClassifier
	approvalVerify ApprovalVerifier
	approvalMaxAge time.Duration
	replayMax      int
	replay         *approvalReplayCache
	strictBias     bool
	mode           EVLMode
	modeSet        bool
	now            func() time.Time
}

// EVLOption configures an EVL.
type EVLOption func(*EVL)

// WithCascadeBreaker enables step 6.
func WithCascadeBreaker(c CascadeBreaker) EVLOption { return func(e *EVL) { e.cascade = c } }

// WithRiskClassifier installs a risk classifier.
func WithRiskClassifier(c RiskClassifier) EVLOption { return func(e *EVL) { e.classifier = c } }

// WithApprovalVerifier installs the human-approval signature verifier.
func WithApprovalVerifier(v ApprovalVerifier) EVLOption { return func(e *EVL) { e.approvalVerify = v } }

// WithApprovalMaxAge sets the maximum age of a human approval (default 15 min).
func WithApprovalMaxAge(d time.Duration) EVLOption { return func(e *EVL) { e.approvalMaxAge = d } }

// WithApprovalReplayCacheSize bounds the number of remembered approval
// signatures (default 10000; n <= 0 selects the default). When the cache is full
// of unexpired entries new approvals are rejected (fail closed).
func WithApprovalReplayCacheSize(n int) EVLOption { return func(e *EVL) { e.replayMax = n } }

// WithStrictBias makes a missing bias disclosure on high-risk payloads a
// rejection (EVL-013) instead of a warning.
func WithStrictBias(strict bool) EVLOption { return func(e *EVL) { e.strictBias = strict } }

// WithMode sets the base mode. A mode that enables cascade_check requires a
// CascadeBreaker. The default is full (cascade active only if a breaker is set).
func WithMode(m EVLMode) EVLOption {
	return func(e *EVL) {
		e.mode = m
		e.modeSet = true
	}
}

// WithClock overrides the clock (tests).
func WithClock(f func() time.Time) EVLOption { return func(e *EVL) { e.now = f } }

// NewEVL returns an error when pur, consent or eal is missing.
func NewEVL(pur *PUR, consent *ConsentManager, eal *EAL, opts ...EVLOption) (*EVL, error) {
	var missing []string
	if pur == nil {
		missing = append(missing, "pur")
	}
	if consent == nil {
		missing = append(missing, "consent")
	}
	if eal == nil {
		missing = append(missing, "eal")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("EVL requires mandatory components: %s", strings.Join(missing, ", "))
	}
	e := &EVL{
		pur:            pur,
		consent:        consent,
		eal:            eal,
		approvalMaxAge: defaultApprovalMaxAge,
		mode:           ModeFull(),
		now:            time.Now,
	}
	for _, o := range opts {
		o(e)
	}
	e.replay = newApprovalReplayCache(e.replayMax)
	if e.modeSet && e.mode.StepEnabled(StepCascade) && e.cascade == nil {
		return nil, errors.New("mode enables cascade_check but no cascade breaker was supplied")
	}
	return e, nil
}

type evlCheck struct {
	passed      bool
	code        EVLCode
	reason      string
	remediation string
	isWarning   bool
	warnings    []string
}

type evlRun struct {
	checks   []string
	warnings []string
}

type evlCtx struct {
	message  map[string]interface{}
	ethics   map[string]interface{}
	payload  map[string]interface{}
	msgType  string
	msgID    string
	sender   string
	receiver string
	domains  []string
	caps     []string
	riskTier string
}

// Validate runs the pipeline. It always returns a non-nil result and logs every
// outcome (PASS and REJECT) to the EAL. Bad input and internal errors, including
// panics and EAL write failures, become REJECT results (EVL-014 / EVL-015).
func (e *EVL) Validate(msg map[string]interface{}) (result *EVLResult) {
	run := &evlRun{}
	defer func() {
		if r := recover(); r != nil {
			result = e.internalError(msg, run)
		}
	}()
	res, err := e.validate(msg, run)
	if err != nil {
		return e.internalError(msg, run)
	}
	return res
}

func (e *EVL) newResult(status string, checks []string, code EVLCode, reason, remediation string, warnings []string) *EVLResult {
	return &EVLResult{
		Status:          status,
		ChecksPerformed: append([]string{}, checks...),
		Code:            code,
		Reason:          reason,
		Remediation:     remediation,
		Warnings:        append([]string{}, warnings...),
		Timestamp:       FormatTimestamp(e.now()),
	}
}

func (e *EVL) internalError(msg map[string]interface{}, run *evlRun) *EVLResult {
	res := &EVLResult{
		Status:          statusReject,
		ChecksPerformed: append([]string{}, run.checks...),
		Code:            EVL015,
		Reason:          "Internal validation error",
		Remediation:     "Retry later or contact the node operator",
		Warnings:        append([]string{}, run.warnings...),
		Timestamp:       FormatTimestamp(time.Now()),
	}
	func() {
		defer func() { _ = recover() }()
		_ = e.logResult(msg, res)
	}()
	return res
}

func (e *EVL) logResult(msg map[string]interface{}, res *EVLResult) error {
	_, err := e.eal.Log(EALRecord{
		MessageID:       safeID(msg, "message_id"),
		MessageType:     safeID(msg, "message_type"),
		Sender:          safeID(msg, "sender", "agent_id"),
		Receiver:        safeID(msg, "receiver", "agent_id"),
		ChecksPerformed: res.ChecksPerformed,
		Result:          res.Status,
		Code:            string(res.Code),
		Reason:          res.Reason,
		Remediation:     res.Remediation,
		Warnings:        res.Warnings,
	})
	return err
}

func safeID(message map[string]interface{}, path ...string) string {
	var cur interface{} = message
	for _, p := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return ""
		}
		cur = m[p]
	}
	s, _ := cur.(string)
	return s
}

func (e *EVL) reject(msg map[string]interface{}, run *evlRun, code EVLCode, reason, remediation string) (*EVLResult, error) {
	res := e.newResult(statusReject, run.checks, code, reason, remediation, run.warnings)
	if err := e.logResult(msg, res); err != nil {
		return nil, err
	}
	return res, nil
}

func newEVLCtx(msg map[string]interface{}) *evlCtx {
	meta := asMap(msg["metadata"])
	msgType, _ := msg["message_type"].(string)
	msgID, _ := msg["message_id"].(string)
	sender, _ := asMap(msg["sender"])["agent_id"].(string)
	receiver, _ := asMap(msg["receiver"])["agent_id"].(string)
	return &evlCtx{
		message:  msg,
		ethics:   asMap(meta["ethics"]),
		payload:  asMap(msg["payload"]),
		msgType:  msgType,
		msgID:    msgID,
		sender:   sender,
		receiver: receiver,
		domains:  ExtractDomains(msg),
		caps:     ExtractCapabilities(msg),
	}
}

func (e *EVL) riskTier(ctx *evlCtx) string {
	tier := string(RiskLimited)
	if declared, ok := ctx.ethics["risk_tier"].(string); ok {
		tier = NormalizeTag(declared)
	}
	if _, known := tierRank[tier]; !known {
		tier = string(RiskHigh) // unknown -> strict
	}
	if e.classifier != nil {
		classified, err := e.classifier.Classify(ctx.domains, ctx.caps)
		if err != nil {
			tier = string(RiskHigh)
		} else {
			c := NormalizeTag(string(classified))
			if _, known := tierRank[c]; !known {
				c = string(RiskHigh)
			}
			if tierRank[c] > tierRank[tier] {
				tier = c
			}
		}
	}
	return tier
}

func (e *EVL) validate(msg map[string]interface{}, run *evlRun) (*EVLResult, error) {
	if problem := validateMessageShape(msg); problem != "" {
		res := e.newResult(statusReject, nil, EVL014, "Malformed message: "+problem,
			"Fix the message structure and resubmit", nil)
		if err := e.logResult(msg, res); err != nil {
			return nil, err
		}
		return res, nil
	}

	ctx := newEVLCtx(msg)
	mode := e.mode
	if declared, ok := ctx.ethics["risk_tier"].(string); ok {
		mode = mode.Merge(ModeFromRiskTier(declared))
	}
	ctx.riskTier = e.riskTier(ctx)

	steps := []struct {
		name string
		fn   func(*evlCtx) evlCheck
	}{
		{StepProhibitedUse, e.stepProhibitedUse},
		{StepConsent, e.stepConsent},
		{StepAutonomy, e.stepAutonomy},
		{StepBias, e.stepBias},
		{StepSynthetic, e.stepSynthetic},
		{StepCascade, e.stepCascade},
	}
	for _, s := range steps {
		if !mode.StepEnabled(s.name) {
			continue
		}
		if s.name == StepCascade && e.cascade == nil {
			continue
		}
		check := s.fn(ctx)
		run.checks = append(run.checks, s.name) // recorded only after the step ran
		run.warnings = append(run.warnings, check.warnings...)
		if check.isWarning && check.reason != "" {
			run.warnings = append(run.warnings, check.reason)
		}
		if !check.passed && !check.isWarning {
			return e.reject(msg, run, check.code, check.reason, check.remediation)
		}
	}

	res := e.newResult(statusPass, run.checks, "", "", "", run.warnings)
	if err := e.logResult(msg, res); err != nil {
		return nil, err
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

func nonEmptyStr(v interface{}) bool {
	s, ok := v.(string)
	return ok && strings.Trim(s, tagTrimCutset) != ""
}

func isListOfStr(v interface{}) bool {
	switch t := v.(type) {
	case []string:
		return true
	case []interface{}:
		for _, x := range t {
			if _, ok := x.(string); !ok {
				return false
			}
		}
		return true
	}
	return false
}

func optDict(parent map[string]interface{}, key, path string) string {
	v := parent[key]
	if v == nil {
		return ""
	}
	if _, ok := v.(map[string]interface{}); !ok {
		return path + " must be an object"
	}
	return ""
}

func optString(v interface{}) bool {
	if v == nil {
		return true
	}
	_, ok := v.(string)
	return ok
}

// validateMessageShape returns a description of the first structural problem,
// or "" if the message is well formed.
func validateMessageShape(m map[string]interface{}) string {
	if m == nil {
		return "message must be an object"
	}
	for _, key := range []string{"message_id", "message_type"} {
		if !nonEmptyStr(m[key]) {
			return key + " must be a non-empty string"
		}
	}
	sender, isMap := m["sender"].(map[string]interface{})
	if !isMap || sender == nil {
		return "sender must be an object"
	}
	if !nonEmptyStr(sender["agent_id"]) {
		return "sender.agent_id must be a non-empty string"
	}
	if v := sender["capabilities"]; v != nil && !isListOfStr(v) {
		return "sender.capabilities must be a list of strings"
	}
	if p := optDict(m, "receiver", "receiver"); p != "" {
		return p
	}
	receiver := asMap(m["receiver"])
	if !optString(receiver["agent_id"]) {
		return "receiver.agent_id must be a string"
	}
	for _, key := range []string{"payload", "metadata"} {
		if p := optDict(m, key, key); p != "" {
			return p
		}
	}
	meta := asMap(m["metadata"])
	for _, key := range []string{"tags", "domains"} {
		if v := meta[key]; v != nil && !isListOfStr(v) {
			return "metadata." + key + " must be a list of strings"
		}
	}
	if !optString(meta["domain"]) {
		return "metadata.domain must be a string"
	}
	if p := optDict(meta, "ethics", "metadata.ethics"); p != "" {
		return p
	}
	ethics := asMap(meta["ethics"])
	if !optString(ethics["risk_tier"]) {
		return "metadata.ethics.risk_tier must be a string"
	}
	if v := ethics["consent_tokens"]; v != nil {
		if _, ok := v.([]interface{}); !ok {
			return "metadata.ethics.consent_tokens must be a list"
		}
	}
	for _, key := range []string{"human_approval", "synthetic_content"} {
		if p := optDict(ethics, key, "metadata.ethics."+key); p != "" {
			return p
		}
	}
	payload := asMap(m["payload"])
	if !optString(payload["knowledge_type"]) {
		return "payload.knowledge_type must be a string"
	}
	if !optString(payload["domain"]) {
		return "payload.domain must be a string"
	}
	for _, key := range []string{"domains", "tags", "capabilities"} {
		if v := payload[key]; v != nil && !isListOfStr(v) {
			return "payload." + key + " must be a list of strings"
		}
	}
	if p := optDict(payload, "constraints", "payload.constraints"); p != "" {
		return p
	}
	constraints := asMap(payload["constraints"])
	if v := constraints["required_capabilities"]; v != nil && !isListOfStr(v) {
		return "payload.constraints.required_capabilities must be a list of strings"
	}
	if v := constraints["domains"]; v != nil && !isListOfStr(v) {
		return "payload.constraints.domains must be a list of strings"
	}
	if p := optDict(constraints, "ethics", "payload.constraints.ethics"); p != "" {
		return p
	}
	return ""
}

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------

func (e *EVL) consentValidator(ctx *evlCtx) ConsentValidatorFunc {
	subject, _ := ctx.ethics["consent_subject"].(string)
	audience := ctx.receiver
	return func(tokens []interface{}, domain string) bool {
		return e.consent.ValidateForDomain(tokens, domain, subject, audience)
	}
}

// Step 1: match against the Prohibited Use Registry (all matches considered).
func (e *EVL) stepProhibitedUse(ctx *evlCtx) evlCheck {
	matches := e.pur.Scan(ctx.message, e.consentValidator(ctx))
	var blocking []PURMatch
	var warns []string
	for _, m := range matches {
		if m.Severity == "warn" {
			warns = append(warns, fmt.Sprintf("PUR advisory %s: %s", m.PURID, m.Description))
		} else {
			blocking = append(blocking, m)
		}
	}
	if len(blocking) > 0 {
		first := blocking[0]
		reason := first.Description
		if len(blocking) > 1 {
			also := make([]string, 0, len(blocking)-1)
			for _, m := range blocking[1:] {
				also = append(also, m.PURID+" "+m.Category)
			}
			reason += " (also: " + strings.Join(also, "; ") + ")"
		}
		return evlCheck{passed: false, code: first.EVLCode, reason: reason,
			remediation: first.Remediation, warnings: warns}
	}
	return evlCheck{passed: true, warnings: warns}
}

// Step 2: validate consent tokens for regulated domains (dot-boundary prefix).
func (e *EVL) stepConsent(ctx *evlCtx) evlCheck {
	regulated := RegulatedDomainsIn(ctx.domains)
	if len(regulated) == 0 {
		return evlCheck{passed: true}
	}
	tokens, _ := ctx.ethics["consent_tokens"].([]interface{})
	if len(tokens) == 0 {
		return evlCheck{
			passed: false, code: EVL007,
			reason:      "Missing consent token for regulated domains: " + pyList(regulated),
			remediation: "Attach valid consent token with matching scope",
		}
	}
	validator := e.consentValidator(ctx)
	for _, d := range regulated {
		if !validator(tokens, d) {
			return evlCheck{
				passed: false, code: EVL007,
				reason:      "No valid consent token covers domain: " + d,
				remediation: "Attach consent token with scope covering " + d,
			}
		}
	}
	return evlCheck{passed: true}
}

// TaskHash is the canonical task hash a human approval binds to:
// lowercase hex SHA3-256 of the canonical JSON (specs/CANONICAL.md section 1:
// null object members dropped, sorted keys, ASCII-escaped) of
// {"message_type": ..., "payload": ...}. It matches EVL.task_hash in the Python
// SDK.
//
// Fail closed on floats: payloads containing floating point numbers (float32,
// float64, or json.Number with a fraction/exponent) cannot be hashed
// byte-identically across languages, so TaskHash returns an error for them.
// The autonomy gate then rejects the approval ("cannot be canonically hashed").
// Encode such values as integers or strings in task payloads.
func TaskHash(msg map[string]interface{}) (string, error) {
	doc := map[string]interface{}{
		"message_type": msg["message_type"],
		"payload":      asMap(msg["payload"]),
	}
	h, err := CanonicalHash(doc)
	if err != nil {
		return "", fmt.Errorf("task hash: payload cannot be canonicalised (floating point numbers and unsupported types are rejected): %w", err)
	}
	return h, nil
}

// approvalSignedFields are the only members covered by a human approval
// signature (same set and order as APPROVAL_SIGNED_FIELDS in the Python SDK).
var approvalSignedFields = []string{"message_id", "task_hash", "approver_id", "approved_at"}

// ApprovalSigningBytes are the canonical bytes a human approval signature must
// cover: the canonical JSON of exactly {approved_at, approver_id, message_id,
// task_hash}. All four members are required non-empty strings, otherwise an
// error is returned. method, scope and signature are NOT part of the signed
// bytes.
func ApprovalSigningBytes(approval map[string]interface{}) ([]byte, error) {
	d := make(map[string]interface{}, len(approvalSignedFields))
	for _, k := range approvalSignedFields {
		v, ok := approval[k].(string)
		if !ok || v == "" {
			return nil, fmt.Errorf("human_approval.%s is required to compute signing bytes", k)
		}
		d[k] = v
	}
	s, err := CanonicalJSON(d)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

func (e *EVL) verifyApproval(data []byte, signature, approverID string) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
		}
	}()
	return e.approvalVerify.Verify(data, signature, approverID)
}

// Step 3: HITL gate for task requests touching physical-actuator domains. The
// gate is derived from the message's domains/capabilities, not from a
// sender-supplied flag.
func (e *EVL) stepAutonomy(ctx *evlCtx) evlCheck {
	constraints := asMap(ctx.payload["constraints"])
	taskEthics := asMap(constraints["ethics"])
	autonomousFlag := truthy(taskEthics["autonomous_execution"])
	if !IsActuatingMessageType(ctx.msgType) && !autonomousFlag {
		return evlCheck{passed: true}
	}
	needsHITL := PhysicalDomainsIn(ctx.domains)
	if len(needsHITL) == 0 {
		return evlCheck{passed: true}
	}
	deny := func(reason, remediation string) evlCheck {
		return evlCheck{passed: false, code: EVL008, reason: reason, remediation: remediation}
	}
	approval := asMap(ctx.ethics["human_approval"])
	if len(approval) == 0 {
		return deny("Task in physical domain "+pyList(needsHITL)+" requires human approval",
			defaultRemediationApprv)
	}
	for _, f := range requiredApprovalFields {
		if !nonEmptyStr(approval[f]) {
			return deny("human_approval record incomplete",
				"Required non-empty fields: "+strings.Join(requiredApprovalFields, ", "))
		}
	}
	approverID, _ := approval["approver_id"].(string)
	if approverID == ctx.sender {
		return deny("human_approval approver must differ from the requesting agent", defaultRemediationApprv)
	}

	// binding: BOTH message_id and task_hash are required and must match.
	boundID, _ := approval["message_id"].(string)
	boundHash, _ := approval["task_hash"].(string)
	if boundID == "" || boundHash == "" {
		return deny("human_approval must carry both message_id and task_hash", defaultRemediationApprv)
	}
	if boundID != ctx.msgID {
		return deny("human_approval is bound to a different message", defaultRemediationApprv)
	}
	th, err := TaskHash(ctx.message)
	if err != nil {
		return deny("task payload cannot be canonically hashed for approval binding",
			"Encode numbers as integers or strings so the task can be bound")
	}
	if boundHash != th {
		return deny("human_approval is bound to a different task", defaultRemediationApprv)
	}

	// freshness
	approvedAtStr, _ := approval["approved_at"].(string)
	approvedAt, err := ParseTimestamp(approvedAtStr)
	if err != nil {
		return deny("human_approval.approved_at is not a valid timestamp", defaultRemediationApprv)
	}
	age := e.now().Sub(approvedAt)
	if age > e.approvalMaxAge {
		return deny("human_approval has expired", defaultRemediationApprv)
	}
	if age < -approvalClockSkew {
		return deny("human_approval.approved_at is in the future", defaultRemediationApprv)
	}

	data, err := ApprovalSigningBytes(approval)
	if err != nil {
		return deny("human_approval cannot be canonicalised", defaultRemediationApprv)
	}
	replayKey := approvalReplayKey(data)

	// replay pre-check (read-only; the approval is recorded only after it verifies)
	if e.replay.seen(replayKey, e.now()) {
		return deny("human_approval already used (replay)", "Obtain a fresh human approval for this message")
	}

	// signature
	if e.approvalVerify == nil {
		return deny("no approval verifier configured; cannot verify human_approval",
			"Configure EVL with WithApprovalVerifier")
	}
	sig, _ := approval["signature"].(string)
	if !e.verifyApproval(data, sig, approverID) {
		return deny("human_approval signature invalid", defaultRemediationApprv)
	}

	// replay protection: only a verified approval is recorded (so forged
	// signatures cannot fill the cache), atomically with the lookup. Entries
	// live for max age + clock skew from now, after which the approval is
	// rejected as expired anyway.
	now := e.now()
	switch e.replay.consume(replayKey, now, now.Add(e.approvalMaxAge+approvalClockSkew)) {
	case replaySeen:
		return deny("human_approval already used (replay)", "Obtain a fresh human approval for this message")
	case replayFull:
		return deny("human_approval replay cache full; cannot accept new approvals",
			"Obtain a fresh human approval for this message")
	}
	return evlCheck{passed: true}
}

// Step 4: bias disclosure check (advisory, or strict -> EVL-013).
func (e *EVL) stepBias(ctx *evlCtx) evlCheck {
	kt, _ := ctx.payload["knowledge_type"].(string)
	if kt != "insight" && kt != "embedding" && kt != "model_delta" {
		return evlCheck{passed: true}
	}
	isHighRisk := ctx.riskTier == string(RiskHigh) || ctx.riskTier == string(RiskUnacceptable)
	hasDisclosure := len(asMap(ctx.ethics["bias_disclosure"])) > 0
	if !hasDisclosure && isHighRisk {
		if e.strictBias {
			return evlCheck{
				passed: false, code: EVL013,
				reason:      "Missing bias_disclosure on high-risk knowledge payload",
				remediation: "Add bias_disclosure with known_biases, mitigation, residual_risk",
			}
		}
		return evlCheck{passed: true, isWarning: true,
			reason: "Advisory: bias_disclosure missing on high-risk payload"}
	}
	return evlCheck{passed: true}
}

// Step 5: verify synthetic content labelling.
func (e *EVL) stepSynthetic(ctx *evlCtx) evlCheck {
	isSynthetic := ctx.payload["is_synthetic"] == true
	kt, _ := ctx.payload["knowledge_type"].(string)
	generated := kt == "generated_text" || kt == "generated_image" ||
		kt == "generated_audio" || kt == "generated_video"
	if !isSynthetic && !generated {
		return evlCheck{passed: true}
	}
	label := asMap(ctx.ethics["synthetic_content"])
	if len(label) == 0 {
		return evlCheck{
			passed: false, code: EVL011,
			reason:      "Synthetic content detected without synthetic_content label",
			remediation: "Add synthetic_content metadata with generation_method and generating_agent",
		}
	}
	var missing []string
	for _, k := range []string{"generated_at", "generating_agent", "generation_method", "is_synthetic"} {
		if _, ok := label[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return evlCheck{
			passed: false, code: EVL011,
			reason:      "Incomplete synthetic_content label, missing: " + pyList(missing),
			remediation: "Complete all required fields",
		}
	}
	if label["is_synthetic"] != true {
		return evlCheck{
			passed: false, code: EVL011,
			reason:      "synthetic_content label does not declare is_synthetic=true",
			remediation: "Label generated content as synthetic",
		}
	}
	return evlCheck{passed: true}
}

// Step 6: record this propagation, then check the cascade circuit breaker. A
// breaker error fails closed.
func (e *EVL) stepCascade(ctx *evlCtx) evlCheck {
	if ctx.msgID != "" && ctx.sender != "" {
		e.cascade.RecordPropagation(ctx.msgID, ctx.sender)
	}
	triggered, err := e.cascade.Check(ctx.msgID)
	if err != nil {
		return evlCheck{
			passed: false, code: EVL015,
			reason:      "Cascade circuit breaker check failed",
			remediation: "Retry later or contact the node operator",
		}
	}
	if triggered {
		return evlCheck{
			passed: false, code: EVL012,
			reason:      "Cascade circuit breaker triggered for " + ctx.msgID,
			remediation: "Wait for cascade pause period or originator confirmation",
		}
	}
	return evlCheck{passed: true}
}
