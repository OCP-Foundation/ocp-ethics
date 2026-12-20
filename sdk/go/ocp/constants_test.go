package ocp

import "testing"

func TestDomainMatches(t *testing.T) {
	cases := []struct {
		name           string
		domain, prefix string
		want           bool
	}{
		{"exact", "healthcare", "healthcare", true},
		{"dotted child bypass attempt", "healthcare.imaging", "healthcare", true},
		{"deep child", "healthcare.imaging.mri", "healthcare", true},
		{"no dot boundary", "healthcarex", "healthcare", false},
		{"prefix longer than domain", "health", "healthcare", false},
		{"parent does not match child scope", "healthcare", "healthcare.oncology", false},
		{"case and whitespace", "  HealthCare.Imaging ", "HEALTHCARE", true},
		{"empty domain", "", "healthcare", false},
		{"empty prefix", "healthcare", "", false},
		{"both empty", "", "", false},
		{"whitespace only", "   ", "healthcare", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := DomainMatches(c.domain, c.prefix); got != c.want {
				t.Fatalf("DomainMatches(%q,%q)=%v want %v", c.domain, c.prefix, got, c.want)
			}
		})
	}
}

func TestRegulatedAndPhysicalDomainsIn(t *testing.T) {
	got := RegulatedDomainsIn([]string{"Healthcare.Imaging", "finance.credit", "healthcarex", "sports", ""})
	want := []string{"finance.credit", "healthcare.imaging"}
	if !equalStrings(got, want) {
		t.Fatalf("RegulatedDomainsIn=%v want %v", got, want)
	}
	got = PhysicalDomainsIn([]string{"robotics.arm", "roboticsx", "defense"})
	want = []string{"defense", "robotics.arm"}
	if !equalStrings(got, want) {
		t.Fatalf("PhysicalDomainsIn=%v want %v", got, want)
	}
}

func TestNormalizeTags(t *testing.T) {
	got := NormalizeTags([]interface{}{" A ", "a", 5, "", "B", nil})
	want := []string{"a", "b"}
	if !equalStrings(got, want) {
		t.Fatalf("NormalizeTags=%v want %v", got, want)
	}
	if len(NormalizeTags("not a list")) != 0 {
		t.Fatal("non-list must normalise to empty")
	}
}

func TestExtractDomainsAndCapabilities(t *testing.T) {
	msg := baseMsg("m1", "knowledge_share")
	withTags(msg, " HealthCare.Imaging ", "")
	msgMeta(msg)["domain"] = "Legal"
	msgPayload(msg)["capabilities"] = []interface{}{"CAP:Finance:Credit:Score", ""}
	withSenderCaps(msg, "cap:custom:x:lethal_force")

	domains := ExtractDomains(msg)
	for _, want := range []string{"healthcare.imaging", "legal", "finance", "finance.credit", "custom", "custom.x"} {
		if !contains(domains, want) {
			t.Errorf("ExtractDomains missing %q in %v", want, domains)
		}
	}
	caps := ExtractCapabilities(msg)
	if !equalStrings(caps, []string{"cap:finance:credit:score", "cap:custom:x:lethal_force"}) {
		t.Fatalf("ExtractCapabilities=%v", caps)
	}
}

func TestEVLCodesMatchPython(t *testing.T) {
	codes := []EVLCode{EVL001, EVL002, EVL003, EVL004, EVL005, EVL006, EVL007, EVL008,
		EVL009, EVL010, EVL011, EVL012, EVL013, EVL014, EVL015}
	want := []string{"EVL-001", "EVL-002", "EVL-003", "EVL-004", "EVL-005", "EVL-006", "EVL-007",
		"EVL-008", "EVL-009", "EVL-010", "EVL-011", "EVL-012", "EVL-013", "EVL-014", "EVL-015"}
	for i, c := range codes {
		if string(c) != want[i] {
			t.Errorf("code %d = %q want %q", i, c, want[i])
		}
	}
	if len(RegulatedDomains) != 14 {
		t.Errorf("RegulatedDomains has %d entries, want 14", len(RegulatedDomains))
	}
}

func TestNormalizeTagStripsOnlyAsciiWhitespace(t *testing.T) {
	ws := string([]rune{' ', 9, 10, 13, 12, 11})
	nbsp := string(rune(0xA0))
	nel := string(rune(0x85))
	emSpace := string(rune(0x2003))
	ideographic := string(rune(0x3000))
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "healthcare", "healthcare"},
		{"upper", "HealthCare", "healthcare"},
		{"all six stripped on both sides", ws + "Finance" + ws, "finance"},
		{"vertical tab and form feed", string(rune(11)) + "x" + string(rune(12)), "x"},
		{"inner whitespace kept", "a b", "a b"},
		{"only whitespace", ws, ""},
		{"nbsp not stripped", nbsp + "x", nbsp + "x"},
		{"nel not stripped", "x" + nel, "x" + nel},
		{"em space not stripped", emSpace + "x" + emSpace, emSpace + "x" + emSpace},
		{"ideographic space not stripped", ideographic + "x", ideographic + "x"},
		{"nbsp only is not empty", nbsp, nbsp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := NormalizeTag(c.in); got != c.want {
				t.Fatalf("NormalizeTag(%q)=%q want %q", c.in, got, c.want)
			}
		})
	}
	if DomainMatches("healthcare"+nbsp, "healthcare") {
		t.Fatal("a domain with a trailing nbsp must not match (not stripped)")
	}
	if got := NormalizeTags([]interface{}{nbsp}); len(got) != 1 {
		t.Fatalf("nbsp-only tag is not empty after normalisation: %v", got)
	}
}
