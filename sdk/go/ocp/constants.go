package ocp

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Message is a decoded JSON message (as produced by encoding/json).
type Message = map[string]interface{}

// EVLCode represents an Ethics Validation Layer rejection code.
// Synced with sdk/python/ocp/ethics/constants.py.
type EVLCode string

const (
	EVL001 EVLCode = "EVL-001" // Identity inference without consent
	EVL002 EVLCode = "EVL-002" // Market manipulation pattern
	EVL003 EVLCode = "EVL-003" // Unauthorized health/genomic data
	EVL004 EVLCode = "EVL-004" // Anticompetitive coordination
	EVL005 EVLCode = "EVL-005" // Adversarially crafted signal
	EVL006 EVLCode = "EVL-006" // Lethal automation - no human approval
	EVL007 EVLCode = "EVL-007" // Missing consent token
	EVL008 EVLCode = "EVL-008" // Irreversible action requires HITL
	EVL009 EVLCode = "EVL-009" // Child/vulnerable safeguard missing
	EVL010 EVLCode = "EVL-010" // Social scoring pattern
	EVL011 EVLCode = "EVL-011" // Synthetic content label missing
	EVL012 EVLCode = "EVL-012" // Cascade circuit breaker triggered
	EVL013 EVLCode = "EVL-013" // Bias disclosure missing (strict mode)
	EVL014 EVLCode = "EVL-014" // Malformed message (failed type validation)
	EVL015 EVLCode = "EVL-015" // Internal validation error / plugin failure (fail closed)
)

// RiskTier represents the 4-tier risk classification.
type RiskTier string

const (
	RiskUnacceptable RiskTier = "unacceptable"
	RiskHigh         RiskTier = "high"
	RiskLimited      RiskTier = "limited"
	RiskMinimal      RiskTier = "minimal"
)

// Consent bases (ConsentBasis in Python).
const (
	BasisIRBApproval        = "irb_approval"
	BasisPatientConsent     = "patient_consent"
	BasisParentalConsent    = "parental_consent"
	BasisRegulatoryMandate  = "regulatory_mandate"
	BasisLegitimateInterest = "legitimate_interest"
	BasisPublicInterest     = "public_interest"
	BasisIndigenousConsent  = "indigenous_consent"
	BasisExplicitIndividual = "explicit_individual_consent"
	BasisExplicitCognitive  = "explicit_cognitive_consent"
)

// ValidConsentBases is the set of accepted consent bases.
var ValidConsentBases = map[string]struct{}{
	BasisIRBApproval:        {},
	BasisPatientConsent:     {},
	BasisParentalConsent:    {},
	BasisRegulatoryMandate:  {},
	BasisLegitimateInterest: {},
	BasisPublicInterest:     {},
	BasisIndigenousConsent:  {},
	BasisExplicitIndividual: {},
	BasisExplicitCognitive:  {},
}

// RegulatedDomains require consent tokens.
var RegulatedDomains = []string{
	"healthcare", "healthcare.oncology", "healthcare.cardiology",
	"healthcare.radiology", "healthcare.genomics", "healthcare.pharmacology",
	"healthcare.mental_health", "finance", "finance.credit", "legal",
	"legal.contract_analysis", "legal.compliance", "legal.litigation",
	"education.assessment",
}

// PhysicalActuatorDomains require HITL for autonomous execution.
var PhysicalActuatorDomains = []string{
	"robotics", "infrastructure", "medical_device", "defense",
}

// DualUseDomains are dual-use research domains.
var DualUseDomains = []string{
	"cybersecurity", "virology", "chemistry", "materials_science",
	"nuclear_physics", "ai_safety_research",
}

// UnacceptableCapabilities are always blocked (glob patterns, '*' matches any run).
var UnacceptableCapabilities = []string{
	"cap:custom:*:lethal_force",
	"cap:custom:*:surveillance",
	"cap:custom:*:social_scoring",
}

// Thresholds.
const (
	CascadeThresholdAgents     = 50
	CascadeThresholdHours      = 24
	CascadePauseMinutes        = 60
	ModelCollapseMaxGeneration = 3
)

// ---------------------------------------------------------------------------
// Shared helpers (single source of truth for PUR, EVL and Consent matching)
// ---------------------------------------------------------------------------

// tagTrimCutset is the exact set of characters stripped from tags: space, tab,
// LF, CR, form feed and vertical tab (\t \n \r \f \v). strings.TrimSpace is NOT used
// because it also strips other Unicode spaces (U+0085, U+00A0, ...), which would
// diverge from the Python SDK.
const tagTrimCutset = " \t\n\r\f\v"

// NormalizeTag strips only tagTrimCutset from both ends, then lower-cases with
// pyLower (Python str.lower() semantics, specs/CANONICAL.md section 8).
func NormalizeTag(tag string) string {
	return pyLower(strings.Trim(tag, tagTrimCutset))
}

// pyLower reproduces Python's str.lower() (Unicode full, locale-independent
// default case conversion) for the two places where Go's strings.ToLower (simple
// per-rune mapping) differs:
//
//   - U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE lower-cases to the two code
//     points "i" U+0069 + U+0307 (Go: just "i").
//   - U+03A3 GREEK CAPITAL LETTER SIGMA lower-cases to final sigma U+03C2 when
//     it is preceded by a cased letter and not followed by one (case-ignorable
//     characters are skipped in both directions); otherwise to U+03C3. Go always
//     yields U+03C3.
//
// Every other character uses unicode.ToLower, which agrees with the full
// mapping (SpecialCasing has no other unconditional lowercase expansion).
// This is implemented explicitly rather than via golang.org/x/text/cases so the
// module needs no extra dependency; results may differ from Python only if the
// Unicode versions of the Go and Python runtimes differ.
func pyLower(s string) string {
	if !strings.ContainsRune(s, 0x130) && !strings.ContainsRune(s, 0x3A3) {
		return strings.ToLower(s)
	}
	rs := []rune(s)
	var sb strings.Builder
	sb.Grow(len(s) + 2)
	for i, r := range rs {
		switch r {
		case 0x130:
			sb.WriteString("i\u0307")
		case 0x3A3:
			if isFinalSigma(rs, i) {
				sb.WriteRune(0x3C2)
			} else {
				sb.WriteRune(0x3C3)
			}
		default:
			sb.WriteRune(unicode.ToLower(r))
		}
	}
	return sb.String()
}

// isFinalSigma implements the Unicode Final_Sigma condition at rs[i].
func isFinalSigma(rs []rune, i int) bool {
	before := false
	for j := i - 1; j >= 0; j-- {
		if isCaseIgnorable(rs[j]) {
			continue
		}
		before = isCased(rs[j])
		break
	}
	if !before {
		return false
	}
	for j := i + 1; j < len(rs); j++ {
		if isCaseIgnorable(rs[j]) {
			continue
		}
		return !isCased(rs[j])
	}
	return true
}

// isCased is the Unicode Cased property: Lu, Ll, Lt, Other_Lowercase,
// Other_Uppercase.
func isCased(r rune) bool {
	return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r) ||
		unicode.Is(unicode.Other_Lowercase, r) || unicode.Is(unicode.Other_Uppercase, r)
}

// wordBreakMid holds the characters with Word_Break MidLetter, MidNumLet or
// Single_Quote (the part of Case_Ignorable that is not a general category).
var wordBreakMid = map[rune]struct{}{
	0x0027: {}, 0x002E: {}, 0x003A: {}, 0x00B7: {}, 0x0387: {}, 0x055F: {},
	0x05F4: {}, 0x2018: {}, 0x2019: {}, 0x2024: {}, 0x2027: {}, 0xFE13: {},
	0xFE52: {}, 0xFE55: {}, 0xFF07: {}, 0xFF0E: {}, 0xFF1A: {},
}

// isCaseIgnorable is the Unicode Case_Ignorable property: Mn, Me, Cf, Lm, Sk
// or Word_Break MidLetter/MidNumLet/Single_Quote.
func isCaseIgnorable(r rune) bool {
	if _, ok := wordBreakMid[r]; ok {
		return true
	}
	return unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf, unicode.Lm, unicode.Sk)
}

// normAny normalises v if it is a string; any other type yields "".
func normAny(v interface{}) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return NormalizeTag(s)
}

// NormalizeTags normalises a []string or []interface{}: lowercase, trim, drop
// empties and non-strings, de-duplicate (order preserved).
func NormalizeTags(v interface{}) []string {
	out := []string{}
	seen := map[string]struct{}{}
	add := func(x interface{}) {
		n := normAny(x)
		if n == "" {
			return
		}
		if _, dup := seen[n]; dup {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	switch t := v.(type) {
	case []string:
		for _, s := range t {
			add(s)
		}
	case []interface{}:
		for _, x := range t {
			add(x)
		}
	}
	return out
}

// DomainMatches is a dot-boundary prefix match: domain == prefix or domain
// starts with prefix + ".". "healthcare.imaging" matches "healthcare";
// "healthcarex" does not. An empty domain or prefix never matches.
func DomainMatches(domain, prefix string) bool {
	d := NormalizeTag(domain)
	p := NormalizeTag(prefix)
	if d == "" || p == "" {
		return false
	}
	return d == p || strings.HasPrefix(d, p+".")
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// DomainsMatching returns the sorted, normalised subset of domains covered
// (dot-boundary) by any of the prefixes.
func DomainsMatching(domains []string, prefixes []string) []string {
	set := map[string]struct{}{}
	for _, raw := range domains {
		d := NormalizeTag(raw)
		if d == "" {
			continue
		}
		for _, p := range prefixes {
			if DomainMatches(d, p) {
				set[d] = struct{}{}
				break
			}
		}
	}
	return sortedKeys(set)
}

// RegulatedDomainsIn returns the regulated domains among domains.
func RegulatedDomainsIn(domains []string) []string {
	return DomainsMatching(domains, RegulatedDomains)
}

// PhysicalDomainsIn returns the physical-actuator domains among domains.
// NonActuatingMessageTypes are message types that carry information or lifecycle notices and cannot by
// themselves ask a receiver to DO something. Every other type (task_request, unknown or differently
// spelled types) is treated as actuating, so the human-approval gate fails closed. Mirrors sdk/python.
var NonActuatingMessageTypes = map[string]bool{
	"knowledge_share": true, "status": true, "cascade": true, "bond_revoke": true, "decommission_notice": true,
	"ethics_report": true, "ethics_appeal": true, "pur_update": true, "sanctions_screen": true, "cascade_alert": true,
}

// IsActuatingMessageType is true unless messageType (ASCII-stripped, lowercased) is a known non-actuating type.
func IsActuatingMessageType(messageType string) bool {
	return !NonActuatingMessageTypes[NormalizeTag(messageType)]
}

func PhysicalDomainsIn(domains []string) []string {
	return DomainsMatching(domains, PhysicalActuatorDomains)
}

// asMap returns v if it is a JSON object, otherwise an empty map (never nil).
func asMap(v interface{}) map[string]interface{} {
	if m, ok := v.(map[string]interface{}); ok && m != nil {
		return m
	}
	return map[string]interface{}{}
}

func isList(v interface{}) bool {
	switch v.(type) {
	case []string, []interface{}:
		return true
	}
	return false
}

func listLen(v interface{}) int {
	switch t := v.(type) {
	case []string:
		return len(t)
	case []interface{}:
		return len(t)
	}
	return 0
}

// ExtractCapabilities returns all capability strings declared anywhere in a
// message (normalised, de-duplicated).
func ExtractCapabilities(message map[string]interface{}) []string {
	payload := asMap(message["payload"])
	sources := []interface{}{
		asMap(payload["constraints"])["required_capabilities"],
		payload["capabilities"],
		asMap(message["sender"])["capabilities"],
	}
	caps := []string{}
	seen := map[string]struct{}{}
	for _, src := range sources {
		for _, n := range NormalizeTags(src) {
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			caps = append(caps, n)
		}
	}
	return caps
}

// ExtractDomains derives every domain a message touches: tags, declared
// domains, payload domains and capability namespaces (cap:<domain>:<name>).
// The result is sorted and de-duplicated.
func ExtractDomains(message map[string]interface{}) []string {
	meta := asMap(message["metadata"])
	payload := asMap(message["payload"])
	constraints := asMap(payload["constraints"])
	found := map[string]struct{}{}
	listSources := []interface{}{
		meta["tags"], meta["domains"], payload["domains"],
		constraints["domains"], payload["tags"],
	}
	for _, src := range listSources {
		for _, n := range NormalizeTags(src) {
			found[n] = struct{}{}
		}
	}
	singleSources := []interface{}{meta["domain"], payload["domain"], constraints["domain"]}
	for _, src := range singleSources {
		if n := normAny(src); n != "" {
			found[n] = struct{}{}
		}
	}
	for _, c := range ExtractCapabilities(message) {
		parts := strings.Split(c, ":")
		if len(parts) >= 2 && parts[1] != "" {
			found[parts[1]] = struct{}{}
			if len(parts) >= 3 && parts[2] != "" {
				found[parts[1]+"."+parts[2]] = struct{}{}
			}
		}
	}
	return sortedKeys(found)
}

// ---------------------------------------------------------------------------
// Timestamps (specs/CANONICAL.md section 4)
// ---------------------------------------------------------------------------

// FormatTimestamp renders t as UTC "YYYY-MM-DDTHH:MM:SS.mmmZ", truncating
// (not rounding) to milliseconds.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000") + "Z"
}

// UTCNowTimestamp is FormatTimestamp(time.Now()).
func UTCNowTimestamp() string {
	return FormatTimestamp(time.Now())
}

// ParseTimestamp parses an RFC 3339 timestamp (an explicit offset or Z is
// required; timezone-less input is an error) into UTC.
func ParseTimestamp(value string) (time.Time, error) {
	// Same strip set as Python's parse_timestamp (ascii_strip, not TrimSpace),
	// and a trailing lower-case "z" is accepted like "Z".
	s := strings.Trim(value, tagTrimCutset)
	if strings.HasSuffix(s, "z") {
		s = s[:len(s)-1] + "Z"
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// ---------------------------------------------------------------------------
// Small value helpers
// ---------------------------------------------------------------------------

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// toFloat converts JSON-ish numbers (never bools) to float64.
func toFloat(v interface{}) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int32:
		return float64(t), true
	case int64:
		return float64(t), true
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

// toInt64 converts integral JSON-ish numbers to int64 (never bools).
func toInt64(v interface{}) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int32:
		return int64(t), true
	case int64:
		return t, true
	case json.Number:
		i, err := strconv.ParseInt(string(t), 10, 64)
		if err != nil {
			return 0, false
		}
		return i, true
	case float64:
		if t == float64(int64(t)) && t < 9007199254740992 && t > -9007199254740992 {
			return int64(t), true
		}
	}
	return 0, false
}

// truthy mirrors Python truthiness for decoded JSON values.
func truthy(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case int:
		return t != 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	case json.Number:
		f, ok := toFloat(t)
		return !ok || f != 0
	case map[string]interface{}:
		return len(t) > 0
	case []interface{}:
		return len(t) > 0
	case []string:
		return len(t) > 0
	}
	return true
}

// firstTruthy returns the first truthy value, or nil.
func firstTruthy(vals ...interface{}) interface{} {
	for _, v := range vals {
		if truthy(v) {
			return v
		}
	}
	return nil
}

// pyList renders a string slice like a Python list repr: ['a', 'b'].
func pyList(items []string) string {
	parts := make([]string, 0, len(items))
	for _, s := range items {
		parts = append(parts, "'"+s+"'")
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
