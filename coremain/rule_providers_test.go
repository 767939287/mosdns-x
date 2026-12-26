package coremain

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/rule_provider"
)

func TestLoadRuleProvidersConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`rule-providers:
  google:
    type: http
    path: rules/google.yaml
    url: https://example.invalid/google.yaml
    interval: 600
    proxy: DIRECT
    behavior: classical
    format: yaml
    size-limit: 12345
    header:
      User-Agent: ["mosdns-test"]
      Authorization: ["Bearer example"]
  local:
    type: inline
    behavior: domain
    payload: ["+.example.com"]
`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.RuleProviders["google"]
	if p.Type != "http" || p.Interval != 600 || p.SizeLimit != 12345 || p.Behavior != "classical" || p.Proxy != "DIRECT" || p.Header["user-agent"][0] != "mosdns-test" {
		t.Fatalf("unexpected provider: %+v", p)
	}
	if len(cfg.RuleProviders["local"].Payload) != 1 {
		t.Fatal("inline payload was lost")
	}
}

func TestRuleProviderNamesBeforeViperNormalization(t *testing.T) {
	for _, data := range []string{
		"rule-providers:\n  Google: {type: inline, behavior: domain}\n  google: {type: inline, behavior: domain}\n",
		"rule-providers: {}\nRULE-PROVIDERS: {}\n",
		"rule-providers:\n  123: {type: inline, behavior: domain}\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadConfig(path); err == nil {
			t.Fatalf("ambiguous provider configuration was accepted: %s", data)
		}
	}
}

func TestRuleProviderIncludes(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(sub, []byte("rule-providers:\n  child:\n    type: inline\n    behavior: domain\n    payload: [child.test]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Include: []string{sub}, RuleProviders: map[string]rule_provider.Config{"main": {Type: "inline", Behavior: "domain", Payload: []string{"main.test"}}}}
	if err := mergeInclude(cfg, 0, nil); err != nil {
		t.Fatal(err)
	}
	if len(cfg.RuleProviders) != 2 {
		t.Fatalf("providers = %v", cfg.RuleProviders)
	}
	cfg = &Config{Include: []string{sub}, RuleProviders: map[string]rule_provider.Config{"child": {Type: "inline", Behavior: "domain"}}}
	if err := mergeInclude(cfg, 0, nil); err == nil {
		t.Fatal("duplicate included provider was accepted")
	}
}

func TestRuleSetQueryAndResponse(t *testing.T) {
	manager, err := rule_provider.NewManager(zap.NewNop(), map[string]rule_provider.Config{
		"domains": {Type: "inline", Behavior: "domain", Payload: []string{"+.example.com"}},
		"ips":     {Type: "inline", Behavior: "ipcidr", Payload: []string{"192.0.2.0/24", "2001:db8::/32"}},
		"clients": {Type: "inline", Behavior: "classical", Payload: []string{"SRC-IP-CIDR,198.51.100.0/24"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	m := &Mosdns{ruleProviders: manager}
	for _, name := range []string{"", "missing"} {
		if _, err := m.NewRuleSetDomainMatcher(name); err == nil {
			t.Fatalf("invalid domain rule provider %q accepted", name)
		}
	}
	for _, tc := range []struct {
		provider string
		want     bool
	}{
		{"Domains", true},
		{"ips", false},
		{"clients", false},
	} {
		matcher, err := m.NewRuleSetDomainMatcher(tc.provider)
		if err != nil {
			t.Fatal(err)
		}
		if _, got := matcher.Match("www.example.com."); got != tc.want {
			t.Errorf("domain match via %s = %v; want %v", tc.provider, got, tc.want)
		}
	}
	if _, err := m.NewRuleSetMatcher([]string{"missing"}, false); err == nil {
		t.Fatal("unknown provider was accepted")
	}
	for _, tc := range []struct {
		name     string
		response bool
		question string
		answers  []dns.RR
		want     bool
	}{
		{"domains", false, "www.example.com.", nil, true},
		{"domains", false, "notexample.com.", nil, false},
		{"ips", false, "www.example.com.", nil, false},
		{"clients", false, "unrelated.test.", nil, true},
		{"domains", true, "www.example.com.", nil, false},
		{"domains", true, "unrelated.test.", []dns.RR{&dns.CNAME{Target: "cdn.example.com."}}, true},
		{"ips", true, "unrelated.test.", []dns.RR{&dns.A{A: net.ParseIP("192.0.2.5")}}, true},
		{"ips", true, "unrelated.test.", []dns.RR{&dns.AAAA{AAAA: net.ParseIP("2001:db8::1")}}, true},
		{"ips", true, "unrelated.test.", []dns.RR{&dns.A{A: net.ParseIP("203.0.113.1")}}, false},
	} {
		t.Run(tc.name+"/"+tc.question, func(t *testing.T) {
			matcher, err := m.NewRuleSetMatcher([]string{tc.name}, tc.response)
			if err != nil {
				t.Fatal(err)
			}
			q := new(dns.Msg)
			q.SetQuestion(tc.question, dns.TypeA)
			qCtx := query_context.NewContext(q, query_context.NewRequestMeta(netip.MustParseAddr("198.51.100.4")))
			if tc.answers != nil {
				r := new(dns.Msg)
				r.SetReply(q)
				r.Answer = tc.answers
				qCtx.SetResponse(r)
			}
			got, err := matcher.Match(context.Background(), qCtx)
			if err != nil || got != tc.want {
				t.Fatalf("Match = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}
