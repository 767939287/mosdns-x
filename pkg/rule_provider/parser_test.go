package rule_provider

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestDomainFormatsAndWildcardSemantics(t *testing.T) {
	for _, format := range []string{"text", "yaml"} {
		t.Run(format, func(t *testing.T) {
			payload := "# comment\n// comment\nexact.example\n+.suffix.example\n*.single.example\n.only.example\nwww.*.middle.example\n"
			if format == "yaml" {
				payload = "payload:\n  - exact.example\n  - '+.suffix.example'\n  - '*.single.example'\n  - .only.example\n  - www.*.middle.example\n"
			}
			r, err := Parse("domain", format, []byte(payload))
			if err != nil {
				t.Fatal(err)
			}
			if r.Len() != 5 {
				t.Fatalf("Len() = %d", r.Len())
			}
			for _, name := range []string{"EXACT.EXAMPLE.", "suffix.example", "a.suffix.example", "a.b.suffix.example", "a.single.example", "a.only.example", "a.b.only.example", "www.a.middle.example"} {
				if !r.MatchDomain(name) {
					t.Errorf("expected match for %q", name)
				}
			}
			for _, name := range []string{"a.exact.example", "notsuffix.example", "single.example", "a.b.single.example", "only.example", "www.a.b.middle.example", "a..single.example", "*.single.example"} {
				if r.MatchDomain(name) {
					t.Errorf("unexpected match for %q", name)
				}
			}
		})
	}
}

func TestIPCIDRFormats(t *testing.T) {
	for _, format := range []string{"yaml", "text"} {
		payload := "192.0.2.9/24\n2001:db8::/32\n"
		if format == "yaml" {
			payload = "payload: [192.0.2.9/24, '2001:db8::/32']"
		}
		r, err := Parse("ipcidr", format, []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"192.0.2.0", "192.0.2.255", "::ffff:192.0.2.3", "2001:db8::1"} {
			if !r.MatchIP(netip.MustParseAddr(value)) {
				t.Errorf("%s: expected match for %s", format, value)
			}
		}
		if r.MatchIP(netip.MustParseAddr("192.0.3.0")) || r.MatchIP(netip.Addr{}) || r.MatchDomain("192.0.2.1") {
			t.Errorf("%s: unexpected IP match", format)
		}
	}
}

func TestIPFamilyIsolation(t *testing.T) {
	for _, tc := range []struct{ behavior, rule string }{{"ipcidr", "::/0"}, {"classical", "IP-CIDR6,::/0"}, {"classical", "SRC-IP-CIDR,::/0"}} {
		r, err := Parse(tc.behavior, "text", []byte(tc.rule))
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"192.0.2.1", "::ffff:192.0.2.1"} {
			ip := netip.MustParseAddr(value)
			if r.Match(Metadata{IPs: []netip.Addr{ip}, ClientIP: ip}) {
				t.Errorf("%s unexpectedly matched IPv4 %s", tc.rule, ip)
			}
		}
		if !r.Match(Metadata{IPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")}, ClientIP: netip.MustParseAddr("2001:db8::1")}) {
			t.Errorf("%s did not match IPv6", tc.rule)
		}
	}
}

func TestClassicalDNSRules(t *testing.T) {
	payload := `DOMAIN,exact.example
DOMAIN-SUFFIX,suffix.example
DOMAIN-KEYWORD,needle
DOMAIN-REGEX,^re[0-9]{1,3}\.example$
IP-CIDR,192.0.2.0/24,no-resolve
IP-CIDR6,2001:db8::/32
SRC-IP-CIDR,198.51.100.0/24,no-resolve
`
	r, err := Parse("classical", "text", []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"EXACT.EXAMPLE.", "suffix.example", "a.suffix.example", "aNEEDLEb.example", "RE12.EXAMPLE"} {
		if !r.Match(Metadata{Domains: []string{"other.example", name}}) {
			t.Errorf("expected domain match for %s", name)
		}
	}
	if !r.Match(Metadata{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}) || !r.Match(Metadata{ClientIP: netip.MustParseAddr("198.51.100.1")}) {
		t.Fatal("expected metadata IP match")
	}
	if r.MatchIP(netip.MustParseAddr("198.51.100.1")) || r.Match(Metadata{ClientIP: netip.MustParseAddr("192.0.2.1")}) || r.MatchDomain("re1234.example") {
		t.Fatal("source, destination or regexp semantics mixed")
	}
	if r.Len() != 7 {
		t.Fatalf("Len() = %d", r.Len())
	}
	all, err := Parse("classical", "text", []byte("MATCH"))
	if err != nil || !all.Match(Metadata{}) || !all.MatchDomain("") || !all.MatchIP(netip.Addr{}) {
		t.Fatalf("MATCH: %v", err)
	}
}

func TestParserRejectsInvalidRules(t *testing.T) {
	cases := []struct {
		behavior, format, payload string
	}{
		{"other", "text", ""},
		{"domain", "other", ""},
		{"domain", "yaml", ""},
		{"domain", "yaml", "[example.com]"},
		{"domain", "yaml", "rules: [example.com]"},
		{"domain", "yaml", "payload: example.com"},
		{"domain", "yaml", "payload: [true]"},
		{"domain", "yaml", "payload: [123]"},
		{"domain", "yaml", "payload: [null]"},
		{"domain", "yaml", "payload: [{domain: example.com}]"},
		{"domain", "yaml", "payload: [&x example.com, *x]"},
		{"domain", "yaml", "payload: []\npayload: []"},
		{"domain", "yaml", "payload: []\n---\npayload: []"},
		{"domain", "text", "a..example"},
		{"domain", "text", "example.com."},
		{"domain", "text", "*partial.example"},
		{"domain", "text", "a.+.example"},
		{"domain", "text", "example.com/path"},
		{"domain", "text", "+"},
		{"ipcidr", "text", "192.0.2.1"},
		{"classical", "text", "DOMAIN"},
		{"classical", "text", "DOMAIN,example.com,DIRECT"},
		{"classical", "text", "DOMAIN-SUFFIX,*.example.com"},
		{"classical", "text", "DOMAIN-KEYWORD,example,DIRECT"},
		{"classical", "text", "DOMAIN-REGEX,(?<=a)b"},
		{"classical", "text", "IP-CIDR,192.0.2.0/24,DIRECT"},
		{"classical", "text", "IP-CIDR6,192.0.2.0/24"},
		{"classical", "text", "IP-CIDR,192.0.2.0/24,no-resolve,no-resolve"},
		{"classical", "text", "SRC-PORT,53"},
		{"classical", "text", "PROCESS-NAME,curl"},
		{"classical", "text", "RULE-SET,other"},
		{"classical", "text", "MATCH,DIRECT"},
		{"classical", "mrs", ""},
	}
	for _, tc := range cases {
		t.Run(tc.behavior+"/"+tc.format+"/"+tc.payload, func(t *testing.T) {
			if _, err := Parse(tc.behavior, tc.format, []byte(tc.payload)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestParserEmptyAndLengthLimits(t *testing.T) {
	for _, tc := range []struct{ format, payload string }{{"text", "# comment\n"}, {"", "payload: []"}} {
		r, err := Parse("domain", tc.format, []byte(tc.payload))
		if err != nil || r.Len() != 0 || r.MatchDomain("example.com") {
			t.Fatalf("empty set: %v", err)
		}
	}
	if _, err := Parse("domain", "text", []byte(strings.Repeat("a", maxRuleSize+1))); err == nil {
		t.Fatal("oversized line accepted")
	}
	if _, err := Parse("domain", "yaml", []byte("payload: ['"+strings.Repeat("a", maxRuleSize+1)+"']")); err == nil {
		t.Fatal("oversized YAML rule accepted")
	}
	if _, err := Parse("domain", "yaml", bytes.Repeat([]byte{' '}, maxYAMLData+1)); err == nil {
		t.Fatal("oversized YAML document accepted before decode")
	}
	var nilSet *RuleSet
	if nilSet.Len() != 0 || nilSet.Match(Metadata{}) || nilSet.MatchDomain("example.com") || nilSet.MatchIP(netip.Addr{}) {
		t.Fatal("nil set must be empty")
	}
}
