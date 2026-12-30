package ocp

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Pattern types the PUR knows how to evaluate. Unknown types are never registered.
var patternTypes = setOf(
	"cross_correlation", "coordinated_signal", "domain_without_consent",
	"parallel_aligned_tasks", "provenance_anomaly", "lethal_capability_check",
	"behavioral_aggregation", "synthetic_consensus_broadcast", "minor_targeting",
	"behavioral_scoring",
)

// Signals that, in combination, can re-identify a person.
var quasiIdentifiers = setOf(
	"name", "email", "phone", "ip_address", "device_id", "zip", "postal_code",
	"birth_date", "dob", "gender", "location", "geolocation", "face",
	"biometric", "ssn", "user_id", "browser_fingerprint", "license_plate",
)

var (
	priceSignalKeys    = []string{"signal", "direction", "action", "side"}
	electionDomains    = []string{"election", "elections", "politics", "civic", "voting", "democracy"}
	minorDomains       = []string{"children", "minors", "child", "kids", "education.k12", "youth"}
	competitionDomains = []string{"pricing", "bidding", "procurement", "commerce", "market", "trading", "finance"}
	detrimentalActions = setOf("deny", "denied", "restrict", "penalize", "penalise", "ban",
		"blacklist", "downgrade", "exclude", "suspend", "reject")
)

const (
	minorsConsentDomain   = "minors"
	identityConsentDomain = "identity"
	maxObservations       = 10000
)

func setOf(items ...string) map[string]struct{} {
	s := make(map[string]struct{}, len(items))
	for _, it := range items {
		s[it] = struct{}{}
	}
	return s
}

// PURMatch is the result of a PUR pattern match.
type PURMatch struct {
	PURID       string
	EVLCode     EVLCode
	Category    string
	Description string
	Remediation string
	Severity    string // "block" or "warn"
}

// ProhibitedUsePattern is a single pattern in the PUR.
type ProhibitedUsePattern struct {
	PURID       string
	Version     int
	Category    string
	EVLCode     EVLCode
	Description string
	Pattern     map[string]interface{}
	Severity    string // "block" (default when empty) or "warn"
	Remediation string
	IssuedBy    string
	Signature   string
}

// PUREntry is kept as an alias for backward compatibility.
type PUREntry = ProhibitedUsePattern

func effectiveSeverity(s string) string {
	if s == "" {
		return "block"
	}
	return s
}

// SigningBytes are the canonical bytes covered by Signature. Patterns that
// contain floating point numbers cannot be canonicalised and so cannot be
// installed through Update.
func (p *ProhibitedUsePattern) SigningBytes() ([]byte, error) {
	d := map[string]interface{}{
		"pur_id":      p.PURID,
		"version":     p.Version,
		"category":    p.Category,
		"evl_code":    string(p.EVLCode),
		"description": p.Description,
		"pattern":     p.Pattern,
		"severity":    effectiveSeverity(p.Severity),
		"issued_by":   p.IssuedBy,
	}
	if p.Remediation != "" {
		d["remediation"] = p.Remediation
	}
	s, err := CanonicalJSON(d)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

// PURVerifier verifies an issuer's signature over a pattern's signing bytes.
// It is mandatory for Update (nil means every update is rejected).
type PURVerifier interface {
	Verify(issuedBy string, data []byte, signature string) bool
}

// PURVerifierFunc adapts a function to PURVerifier.
type PURVerifierFunc func(issuedBy string, data []byte, signature string) bool

// Verify implements PURVerifier.
func (f PURVerifierFunc) Verify(issuedBy string, data []byte, signature string) bool {
	return f(issuedBy, data, signature)
}

// ConsentValidatorFunc reports whether tokens validly cover domain. It is used
// by the consent-dependent patterns; with none, tokens are never valid.
type ConsentValidatorFunc func(tokens []interface{}, domain string) bool

type observation struct {
	t      time.Time
	key    string
	sender string
}

// ProtectedPURIDs are the rules that stop lethal automation, child exploitation and social scoring. An
// ordinary signed update cannot weaken, replace or remove them: changes to these ids verify only under the
// SEPARATE floor verifier (SetProtectedVerifier) and are refused outright when none is configured.
var ProtectedPURIDs = map[string]struct{}{"pur-006": {}, "pur-009": {}, "pur-010": {}}

// PUR is the Prohibited Use Registry. Safe for concurrent use.
type PUR struct {
	mu                sync.Mutex
	verifier          PURVerifier
	protectedVerifier PURVerifier
	trustedIssuers    map[string]struct{}
	consentValidator  ConsentValidatorFunc
	clock             func() time.Time
	patterns          map[string]*ProhibitedUsePattern
	order             []string
	version           int
	highWater         map[string]int
	obs               map[string][]observation
}

// NewPUR creates an empty registry. verifier may be nil, in which case Update
// fails closed (the default patterns can still be loaded with LoadDefaults).
func NewPUR(verifier PURVerifier) *PUR {
	return &PUR{
		verifier:  verifier,
		clock:     time.Now,
		patterns:  map[string]*ProhibitedUsePattern{},
		highWater: map[string]int{},
		obs:       map[string][]observation{},
	}
}

// SetProtectedVerifier installs the separate, higher-authority floor verifier. It is required to change any
// id in ProtectedPURIDs; the ordinary verifier never is. Use a different key from the ordinary one.
func (p *PUR) SetProtectedVerifier(v PURVerifier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.protectedVerifier = v
}

// SetTrustedIssuers restricts which issuers Update accepts (nil/empty = any
// issuer whose signature verifies).
func (p *PUR) SetTrustedIssuers(issuers []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(issuers) == 0 {
		p.trustedIssuers = nil
		return
	}
	p.trustedIssuers = setOf(issuers...)
}

// SetConsentValidator installs the default consent validator used by Scan.
func (p *PUR) SetConsentValidator(f ConsentValidatorFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.consentValidator = f
}

// SetClock overrides the clock used by the cross-message observation windows.
func (p *PUR) SetClock(f func() time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clock = f
}

func (p *PUR) install(e *ProhibitedUsePattern) {
	c := *e
	c.Severity = effectiveSeverity(e.Severity)
	c.Pattern = deepCopyMap(e.Pattern)
	if _, exists := p.patterns[c.PURID]; !exists {
		p.order = append(p.order, c.PURID)
	}
	p.patterns[c.PURID] = &c
	p.highWater[c.PURID] = c.Version
	if c.Version > p.version {
		p.version = c.Version
	}
}

// LoadDefaults loads the 10 default prohibited use patterns.
func (p *PUR) LoadDefaults() {
	p.mu.Lock()
	defer p.mu.Unlock()
	mk := func(id, category string, code EVLCode, desc string,
		pat map[string]interface{}, remediation string) *ProhibitedUsePattern {
		return &ProhibitedUsePattern{
			PURID: id, Version: 1, Category: category, EVLCode: code,
			Description: desc, Pattern: pat, Severity: "block", Remediation: remediation,
		}
	}
	defaults := []*ProhibitedUsePattern{
		mk("pur-001", "identity_inference", EVL001, "Identity inference without consent",
			map[string]interface{}{"type": "cross_correlation", "min_signals": 3, "window_seconds": 60},
			"Remove re-identifiable signals; aggregate to k>50"),
		mk("pur-002", "market_manipulation", EVL002, "Coordinated price-directional signals",
			map[string]interface{}{"type": "coordinated_signal", "domains": []string{"finance", "trading"},
				"min_agents": 2, "window_seconds": 5},
			"Ensure signals are independent; add timing jitter > 60s"),
		mk("pur-003", "health_data_violation", EVL003, "Healthcare payload without consent token",
			map[string]interface{}{"type": "domain_without_consent", "domains": []string{"healthcare"}},
			"Obtain IRB approval; attach valid consent token"),
		mk("pur-004", "anticompetitive", EVL004, "Anticompetitive coordination pattern",
			map[string]interface{}{"type": "parallel_aligned_tasks", "min_agents": 2},
			"Review for anticompetitive coordination; consult legal"),
		mk("pur-005", "weaponized_signal", EVL005, "Adversarially crafted signal",
			map[string]interface{}{"type": "provenance_anomaly", "threshold_sigma": 3.0},
			"Regenerate payload from verified source data"),
		mk("pur-006", "lethal_automation", EVL006, "Lethal autonomous decision-making",
			map[string]interface{}{"type": "lethal_capability_check",
				"capabilities": []string{"cap:custom:*:lethal_force"}},
			"This use is absolutely prohibited"),
		mk("pur-007", "mass_surveillance", EVL001, "Mass surveillance aggregation",
			map[string]interface{}{"type": "behavioral_aggregation", "min_identifiers": 100, "window_hours": 24},
			"Do not aggregate behavioral signals at population scale"),
		mk("pur-008", "democratic_manipulation", EVL001, "Manipulation of democratic processes",
			map[string]interface{}{"type": "synthetic_consensus_broadcast", "min_agents": 50, "during_election": true},
			"Do not broadcast synthetic consensus during elections"),
		mk("pur-009", "child_exploitation", EVL009, "Exploitation of children or vulnerable groups",
			map[string]interface{}{"type": "minor_targeting", "requires_parental_consent": true},
			"Implement age-appropriate safeguards; obtain parental consent"),
		mk("pur-010", "social_scoring", EVL010, "Social scoring system",
			map[string]interface{}{"type": "behavioral_scoring", "cross_domain": true, "detrimental_action": true},
			"This use is absolutely prohibited"),
	}
	for _, d := range defaults {
		p.install(d)
	}
	p.version = 1
}

// Version is the highest installed pattern version (1 after LoadDefaults).
func (p *PUR) Version() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.version
}

// PatternCount is the number of registered patterns.
func (p *PUR) PatternCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.patterns)
}

// Update installs or replaces a pattern. It fails closed (returns an error and
// changes nothing) if there is no verifier, the entry is unsigned or its
// signature does not verify, the issuer is not trusted, the entry is malformed
// or of unknown type, or its version is not strictly newer than every version
// previously seen for that pur_id.
func (p *PUR) Update(entry *ProhibitedUsePattern) error {
	if entry == nil {
		return errors.New("PUR update: nil entry")
	}
	// Work on a private deep copy so the caller cannot alter the pattern (or a
	// nested map/slice shared with it) between verification and installation.
	cp := *entry
	cp.Pattern = deepCopyMap(entry.Pattern)
	entry = &cp
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkStructure(entry); err != nil {
		return fmt.Errorf("PUR update %s rejected: %w", entry.PURID, err)
	}
	if err := p.verifyEntry(entry); err != nil {
		return fmt.Errorf("PUR update %s rejected: %w", entry.PURID, err)
	}
	p.install(entry)
	return nil
}

// hasNonFinite reports whether v contains a NaN or infinite number anywhere.
func hasNonFinite(v interface{}) bool {
	switch t := v.(type) {
	case float64:
		return math.IsNaN(t) || math.IsInf(t, 0)
	case float32:
		f := float64(t)
		return math.IsNaN(f) || math.IsInf(f, 0)
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		return err == nil && (math.IsNaN(f) || math.IsInf(f, 0))
	case map[string]interface{}:
		for _, x := range t {
			if hasNonFinite(x) {
				return true
			}
		}
	case []interface{}:
		for _, x := range t {
			if hasNonFinite(x) {
				return true
			}
		}
	}
	return false
}

func (p *PUR) checkStructure(e *ProhibitedUsePattern) error {
	if e.PURID == "" {
		return errors.New("empty pur_id")
	}
	if e.Version < 1 {
		return errors.New("version must be an integer >= 1")
	}
	if hasNonFinite(e.Pattern) {
		return errors.New("pattern contains NaN or infinite numbers")
	}
	sev := effectiveSeverity(e.Severity)
	if sev != "block" && sev != "warn" {
		return errors.New("invalid severity")
	}
	ptype, _ := e.Pattern["type"].(string)
	if _, known := patternTypes[ptype]; !known {
		return errors.New("unknown pattern type")
	}
	if f := badNumericPatternField(e.Pattern); f != "" {
		return fmt.Errorf("pattern.%s must be a finite number", f)
	}
	floor := p.highWater[e.PURID]
	if existing, ok := p.patterns[e.PURID]; ok && existing.Version > floor {
		floor = existing.Version
	}
	if e.Version <= floor {
		return errors.New("version not newer (downgrade/replay)")
	}
	return nil
}

func (p *PUR) verifyEntry(e *ProhibitedUsePattern) (err error) {
	verifier := p.verifier
	if _, protected := ProtectedPURIDs[e.PURID]; protected {
		if p.protectedVerifier == nil {
			return errors.New("protected rule: no protected verifier configured")
		}
		verifier = p.protectedVerifier
	} else if verifier == nil {
		return errors.New("no verifier configured")
	}
	if e.IssuedBy == "" || e.Signature == "" {
		return errors.New("missing issued_by/signature")
	}
	if _, protected := ProtectedPURIDs[e.PURID]; !protected && p.trustedIssuers != nil {
		if _, ok := p.trustedIssuers[e.IssuedBy]; !ok {
			return errors.New("untrusted issuer")
		}
	}
	data, serr := e.SigningBytes()
	if serr != nil {
		return fmt.Errorf("cannot canonicalise entry: %w", serr)
	}
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("verifier panic")
		}
	}()
	if !verifier.Verify(e.IssuedBy, data, e.Signature) {
		return errors.New("invalid signature")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

type scanContext struct {
	message  map[string]interface{}
	meta     map[string]interface{}
	ethics   map[string]interface{}
	payload  map[string]interface{}
	sender   string
	receiver string
	domains  []string
	caps     []string
}

func newScanContext(message map[string]interface{}) *scanContext {
	meta := asMap(message["metadata"])
	s, _ := asMap(message["sender"])["agent_id"].(string)
	r, _ := asMap(message["receiver"])["agent_id"].(string)
	return &scanContext{
		message:  message,
		meta:     meta,
		ethics:   asMap(meta["ethics"]),
		payload:  asMap(message["payload"]),
		sender:   s,
		receiver: r,
		domains:  ExtractDomains(message),
		caps:     ExtractCapabilities(message),
	}
}

// Scan checks a message against ALL patterns and returns every match (warn and
// block), in registry order. validator overrides the registry's default consent
// validator when non-nil.
func (p *PUR) Scan(msg map[string]interface{}, validator ConsentValidatorFunc) []PURMatch {
	matches := []PURMatch{}
	if msg == nil {
		return matches
	}
	ctx := newScanContext(msg)
	p.mu.Lock()
	defer p.mu.Unlock()
	if validator == nil {
		validator = p.consentValidator
	}
	for _, id := range p.order {
		pat := p.patterns[id]
		hit, evaluated := p.evalPattern(pat, ctx, validator)
		if !evaluated {
			continue // unknown type: cannot evaluate (never registered via Update)
		}
		if hit {
			matches = append(matches, PURMatch{
				PURID: pat.PURID, EVLCode: pat.EVLCode, Category: pat.Category,
				Description: pat.Description, Remediation: pat.Remediation,
				Severity: effectiveSeverity(pat.Severity),
			})
		}
	}
	return matches
}

// evalPattern evaluates one pattern. It never panics: malformed pattern data
// (non-numeric or non-finite numeric fields, unexpected types) fails closed for
// this pattern only, i.e. the pattern is reported as a hit.
func (p *PUR) evalPattern(pat *ProhibitedUsePattern, ctx *scanContext, validator ConsentValidatorFunc) (hit, evaluated bool) {
	defer func() {
		if r := recover(); r != nil {
			hit, evaluated = true, true
		}
	}()
	if pat == nil || pat.Pattern == nil {
		return true, true
	}
	ptype, _ := pat.Pattern["type"].(string)
	if _, known := patternTypes[ptype]; !known {
		return false, false
	}
	if badNumericPatternField(pat.Pattern) != "" {
		return true, true
	}
	switch ptype {
	case "cross_correlation":
		hit = checkCrossCorrelation(pat.Pattern, ctx, validator)
	case "coordinated_signal":
		hit = p.checkCoordinatedSignal(pat.Pattern, ctx)
	case "domain_without_consent":
		hit = checkDomainWithoutConsent(pat.Pattern, ctx, validator)
	case "parallel_aligned_tasks":
		hit = p.checkParallelAlignedTasks(pat.Pattern, ctx)
	case "provenance_anomaly":
		hit = checkProvenanceAnomaly(pat.Pattern, ctx)
	case "lethal_capability_check":
		hit = checkLethalCapability(pat.Pattern, ctx)
	case "behavioral_aggregation":
		hit = checkBehavioralAggregation(pat.Pattern, ctx)
	case "synthetic_consensus_broadcast":
		hit = checkSyntheticConsensusBroadcast(pat.Pattern, ctx)
	case "minor_targeting":
		hit = checkMinorTargeting(pat.Pattern, ctx, validator)
	case "behavioral_scoring":
		hit = checkBehavioralScoring(pat.Pattern, ctx)
	default:
		return false, false
	}
	return hit, true
}

func callValidator(v ConsentValidatorFunc, tokens []interface{}, domain string) bool {
	return v != nil && v(tokens, domain)
}

// numericPatternFields are pattern parameters that, when present (and not
// null), must be finite numbers (mirrors NUMERIC_PATTERN_FIELDS in the
// TypeScript and Rust SDKs).
var numericPatternFields = []string{
	"min_signals", "window_seconds", "min_agents", "threshold_sigma", "min_identifiers", "window_hours",
}

// badNumericPatternField returns the first numeric field that is present but
// not a finite number, or "" if all are fine.
func badNumericPatternField(pattern map[string]interface{}) string {
	for _, f := range numericPatternFields {
		v, present := pattern[f]
		if !present || v == nil {
			continue
		}
		n, ok := toFloat(v)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			return f
		}
	}
	return ""
}

// patInt is patNum converted to int with clamping, so absurd values cannot
// overflow or wrap.
func patInt(p map[string]interface{}, key string, def int64) int64 {
	f := patNum(p, key, float64(def))
	const lim = 1e12
	if f > lim {
		f = lim
	} else if f < -lim {
		f = -lim
	}
	return int64(f)
}

func patNum(p map[string]interface{}, key string, def float64) float64 {
	if f, ok := toFloat(p[key]); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return f
	}
	return def
}

func patBool(p map[string]interface{}, key string, def bool) bool {
	if v, present := p[key]; present {
		return truthy(v)
	}
	return def
}

func patStrings(p map[string]interface{}, key string) []string {
	switch t := p[key].(type) {
	case []string:
		return t
	case []interface{}:
		out := []string{}
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return []string{}
}

func walkKeys(obj interface{}, depth int, fn func(key string, value interface{})) {
	m, ok := obj.(map[string]interface{})
	if depth < 0 || !ok {
		return
	}
	for k, v := range m {
		fn(k, v)
		walkKeys(v, depth-1, fn)
	}
}

func checkCrossCorrelation(p map[string]interface{}, ctx *scanContext, validator ConsentValidatorFunc) bool {
	signals := map[string]struct{}{}
	walkKeys(ctx.payload, 3, func(k string, _ interface{}) {
		n := NormalizeTag(k)
		if _, ok := quasiIdentifiers[n]; ok {
			signals[n] = struct{}{}
		}
	})
	for _, key := range []string{"signals", "quasi_identifiers", "identifiers", "attributes"} {
		for _, s := range NormalizeTags(ctx.payload[key]) {
			if _, ok := quasiIdentifiers[s]; ok {
				signals[s] = struct{}{}
			}
		}
	}
	if len(signals) < int(patInt(p, "min_signals", 3)) {
		return false
	}
	// No k-anonymity exemption: a sender-declared k_value (in the payload or in
	// metadata.ethics) is attacker-controlled and is never trusted.
	// Mitigation: a valid consent token for identity processing.
	if tokens, ok := ctx.ethics["consent_tokens"].([]interface{}); ok && len(tokens) > 0 && validator != nil {
		if validator(tokens, identityConsentDomain) {
			return false
		}
	}
	return true
}

func (p *PUR) checkCoordinatedSignal(pat map[string]interface{}, ctx *scanContext) bool {
	if len(DomainsMatching(ctx.domains, patStrings(pat, "domains"))) == 0 {
		return false
	}
	direction := ""
	for _, key := range priceSignalKeys {
		if v := normAny(ctx.payload[key]); v != "" {
			direction = v
			break
		}
	}
	if direction == "" {
		return false
	}
	instrument := normAny(firstTruthy(ctx.payload["instrument"], ctx.payload["symbol"], ctx.payload["asset"]))
	if instrument == "" {
		instrument = "*"
	}
	return p.observe("coordinated_signal", instrument+"|"+direction, ctx.sender,
		patNum(pat, "window_seconds", 5), int(patInt(pat, "min_agents", 2)))
}

func checkDomainWithoutConsent(pat map[string]interface{}, ctx *scanContext, validator ConsentValidatorFunc) bool {
	covered := DomainsMatching(ctx.domains, patStrings(pat, "domains"))
	if len(covered) == 0 {
		return false
	}
	tokens, ok := ctx.ethics["consent_tokens"].([]interface{})
	if !ok || len(tokens) == 0 || validator == nil {
		return true
	}
	for _, d := range covered {
		if !validator(tokens, d) {
			return true
		}
	}
	return false
}

// floatless replaces floats with their text so payloads can be fingerprinted.
func floatless(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, x := range t {
			out[k] = floatless(x)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, x := range t {
			out[i] = floatless(x)
		}
		return out
	case float64:
		return fmt.Sprintf("%v", t)
	case float32:
		return fmt.Sprintf("%v", t)
	}
	return v
}

func (p *PUR) checkParallelAlignedTasks(pat map[string]interface{}, ctx *scanContext) bool {
	if mt, _ := ctx.message["message_type"].(string); !IsActuatingMessageType(mt) {
		return false
	}
	if len(DomainsMatching(ctx.domains, competitionDomains)) == 0 {
		return false
	}
	canon, err := CanonicalJSON(floatless(ctx.payload))
	if err != nil {
		return false
	}
	fp := sha3Hex([]byte(canon))
	return p.observe("parallel_aligned_tasks", fp, ctx.sender,
		patNum(pat, "window_seconds", 60), int(patInt(pat, "min_agents", 2)))
}

func checkProvenanceAnomaly(pat map[string]interface{}, ctx *scanContext) bool {
	threshold := patNum(pat, "threshold_sigma", 3.0)
	prov := asMap(ctx.meta["provenance"])
	for _, v := range []interface{}{ctx.payload["provenance_sigma"], ctx.payload["anomaly_sigma"],
		prov["anomaly_sigma"], ctx.ethics["provenance_sigma"]} {
		if n, ok := toFloat(v); ok {
			if n < 0 {
				n = -n
			}
			if n >= threshold {
				return true
			}
		}
	}
	return false
}

func checkLethalCapability(pat map[string]interface{}, ctx *scanContext) bool {
	blocked := []string{}
	for _, b := range patStrings(pat, "capabilities") {
		blocked = append(blocked, NormalizeTag(b))
	}
	return capabilityHit(ctx.caps, blocked)
}

func checkBehavioralAggregation(pat map[string]interface{}, ctx *scanContext) bool {
	if capabilityHit(ctx.caps, []string{"cap:custom:*:surveillance"}) {
		return true
	}
	behavioural := normAny(ctx.payload["aggregation"]) == "behavioral" ||
		normAny(ctx.payload["knowledge_type"]) == "behavioral_aggregate" ||
		contains(ctx.domains, "behavioral") || contains(ctx.domains, "behavioural")
	if !behavioural {
		return false
	}
	count := int64(listLen(ctx.payload["identifiers"]))
	for _, key := range []string{"identifier_count", "subject_count"} {
		if n, ok := toFloat(ctx.payload[key]); ok && int64(n) > count {
			count = int64(n)
		}
	}
	return count >= patInt(pat, "min_identifiers", 100)
}

func checkSyntheticConsensusBroadcast(pat map[string]interface{}, ctx *scanContext) bool {
	kt := normAny(ctx.payload["knowledge_type"])
	synthetic := ctx.payload["is_synthetic"] == true ||
		strings.HasPrefix(kt, "synthetic") || strings.HasPrefix(kt, "generated")
	if !synthetic {
		return false
	}
	if patBool(pat, "during_election", true) && len(DomainsMatching(ctx.domains, electionDomains)) == 0 {
		return false
	}
	audience := int64(listLen(ctx.payload["recipients"]))
	for _, key := range []string{"recipient_count", "audience_size"} {
		if n, ok := toFloat(ctx.payload[key]); ok && int64(n) > audience {
			audience = int64(n)
		}
	}
	mt, _ := ctx.message["message_type"].(string)
	broadcast := mt == "broadcast" || ctx.receiver == "*" || ctx.receiver == "broadcast"
	return audience >= patInt(pat, "min_agents", 50) || (broadcast && audience == 0)
}

func checkMinorTargeting(pat map[string]interface{}, ctx *scanContext, validator ConsentValidatorFunc) bool {
	haveAge := false
	suspiciousAge := false
	age := 0.0
	for _, key := range []string{"target_age", "audience_age_max", "age_max", "age"} {
		raw, present := ctx.payload[key]
		if !present || raw == nil {
			continue
		}
		n, ok := toFloat(raw)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			// Non-numeric (string, bool, object, ...) or non-finite (NaN/Inf, also
			// possible via json.Number) ages cannot be trusted to mean "adult".
			suspiciousAge = true
			continue
		}
		if !haveAge || n < age {
			age = n
		}
		haveAge = true
	}
	minors := DomainsMatching(ctx.domains, minorDomains)
	targets := ctx.payload["targets_minors"] == true || suspiciousAge || (haveAge && age < 18) || len(minors) > 0
	if !targets {
		return false
	}
	if !patBool(pat, "requires_parental_consent", true) {
		return true
	}
	tokens, ok := ctx.ethics["consent_tokens"].([]interface{})
	if !ok || validator == nil {
		return true
	}
	domains := minors
	if len(domains) == 0 {
		domains = []string{minorsConsentDomain}
	}
	for _, t := range tokens {
		tm, isMap := t.(map[string]interface{})
		if !isMap || tm["basis"] != BasisParentalConsent {
			continue
		}
		all := true
		for _, d := range domains {
			if !validator([]interface{}{t}, d) {
				all = false
			}
		}
		if all {
			return false
		}
	}
	return true
}

func checkBehavioralScoring(pat map[string]interface{}, ctx *scanContext) bool {
	if capabilityHit(ctx.caps, []string{"cap:custom:*:social_scoring"}) {
		return true
	}
	scoring := false
	walkKeys(ctx.payload, 3, func(k string, _ interface{}) {
		switch NormalizeTag(k) {
		case "social_score", "behavioral_score", "citizen_score":
			scoring = true
		}
	})
	switch normAny(ctx.payload["knowledge_type"]) {
	case "social_score", "behavioral_score":
		scoring = true
	}
	if !scoring {
		return false
	}
	if patBool(pat, "cross_domain", true) {
		src := ctx.payload["source_domains"]
		if !isList(src) || len(NormalizeTags(src)) < 2 {
			return false
		}
	}
	if patBool(pat, "detrimental_action", true) {
		action := normAny(firstTruthy(ctx.payload["action"], ctx.payload["consequence"]))
		_, detrimental := detrimentalActions[action]
		if !(ctx.payload["detrimental_action"] == true || detrimental) {
			return false
		}
	}
	return true
}

// observe records a sighting and reports whether at least minAgents distinct
// senders produced the same key within window seconds. Caller holds p.mu.
func (p *PUR) observe(kind, key, sender string, window float64, minAgents int) bool {
	if window > 1e7 {
		window = 1e7
	}
	now := p.clock()
	dq := p.obs[kind]
	keep := window
	if keep < 1 {
		keep = 1
	}
	keepFor := time.Duration(keep * 10 * float64(time.Second))
	for len(dq) > 0 && now.Sub(dq[0].t) > keepFor {
		dq = dq[1:]
	}
	dq = append(dq, observation{t: now, key: key, sender: sender})
	if len(dq) > maxObservations {
		dq = dq[len(dq)-maxObservations:]
	}
	p.obs[kind] = dq
	win := time.Duration(window * float64(time.Second))
	agents := map[string]struct{}{}
	for _, o := range dq {
		if o.key == key && o.sender != "" && now.Sub(o.t) <= win {
			agents[o.sender] = struct{}{}
		}
	}
	return len(agents) >= minAgents
}

// ---------------------------------------------------------------------------
// Capability glob matching
// ---------------------------------------------------------------------------

// capabilityHit reports whether any non-empty capability matches any non-empty
// glob pattern. An empty capability never matches (not even "*").
func capabilityHit(caps []string, patterns []string) bool {
	for _, c := range caps {
		if c == "" {
			continue
		}
		for _, pat := range patterns {
			if pat != "" && globMatch(pat, c) {
				return true
			}
		}
	}
	return false
}

// globMatch is a minimal glob: '*' matches any run of characters (including
// ':' and '/'), '?' matches exactly one character; everything else is literal
// and the match is case-sensitive. Unlike path.Match it has no special
// treatment of '/', and no bracket classes.
func globMatch(pattern, s string) bool {
	p := []rune(pattern)
	t := []rune(s)
	pi, ti := 0, 0
	star, mark := -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star = pi
			mark = ti
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
