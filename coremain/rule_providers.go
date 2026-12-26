package coremain

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"

	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/rule_provider"
)

func validateRuleProviderNames(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	root := doc.Content[0]
	seen := make(map[string]struct{})
	found := false
	for i := 0; i < len(root.Content); i += 2 {
		if !strings.EqualFold(root.Content[i].Value, "rule-providers") {
			continue
		}
		if found {
			return fmt.Errorf("duplicated rule-providers section")
		}
		found = true
		providers := root.Content[i+1]
		if providers.Kind != yaml.MappingNode {
			return fmt.Errorf("rule-providers must be a mapping")
		}
		for j := 0; j < len(providers.Content); j += 2 {
			key := providers.Content[j]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("rule provider names must be strings")
			}
			name := strings.ToLower(key.Value)
			if _, exists := seen[name]; exists {
				return fmt.Errorf("duplicated rule provider %q", key.Value)
			}
			seen[name] = struct{}{}
		}
	}
	return nil
}

func mergeRuleProviders(dst, src *Config) error {
	if dst.RuleProviders == nil {
		dst.RuleProviders = make(map[string]rule_provider.Config)
	}
	for name, cfg := range src.RuleProviders {
		if _, exists := dst.RuleProviders[name]; exists {
			return fmt.Errorf("duplicated rule provider %s", name)
		}
		dst.RuleProviders[name] = cfg
	}
	return nil
}

type RuleSetDomainMatcher struct {
	provider *rule_provider.Provider
}

func (m *Mosdns) NewRuleSetDomainMatcher(name string) (*RuleSetDomainMatcher, error) {
	if m.ruleProviders != nil && name != "" {
		if p := m.ruleProviders.Get(name); p != nil {
			return &RuleSetDomainMatcher{provider: p}, nil
		}
	}
	return nil, fmt.Errorf("rule provider %q is not configured", name)
}

func (m *RuleSetDomainMatcher) Match(name string) (struct{}, bool) {
	return struct{}{}, m.provider.MatchDomain(name)
}

func (m *RuleSetDomainMatcher) Len() int { return m.provider.Len() }

func (m *Mosdns) NewRuleSetMatcher(names []string, response bool) (executable_seq.Matcher, error) {
	matcher := &ruleSetMatcher{response: response}
	for _, name := range names {
		if m.ruleProviders == nil {
			return nil, fmt.Errorf("rule provider %q is not configured", name)
		}
		provider := m.ruleProviders.Get(name)
		if provider == nil {
			return nil, fmt.Errorf("rule provider %q is not configured", name)
		}
		matcher.providers = append(matcher.providers, provider)
	}
	return matcher, nil
}

type ruleSetMatcher struct {
	providers []*rule_provider.Provider
	response  bool
}

func (m *ruleSetMatcher) Match(_ context.Context, qCtx *query_context.Context) (bool, error) {
	meta := rule_provider.Metadata{ClientIP: qCtx.ReqMeta().GetClientAddr()}
	if m.response {
		r := qCtx.R()
		if r == nil {
			return false, nil
		}
		for _, rr := range r.Answer {
			switch rr := rr.(type) {
			case *dns.CNAME:
				meta.Domains = append(meta.Domains, rr.Target)
			case *dns.A:
				if ip, ok := netip.AddrFromSlice(rr.A); ok {
					meta.IPs = append(meta.IPs, ip.Unmap())
				}
			case *dns.AAAA:
				if ip, ok := netip.AddrFromSlice(rr.AAAA); ok {
					meta.IPs = append(meta.IPs, ip.Unmap())
				}
			}
		}
	} else {
		for _, question := range qCtx.Q().Question {
			meta.Domains = append(meta.Domains, question.Name)
		}
	}
	for _, provider := range m.providers {
		if provider.Match(meta) {
			return true, nil
		}
	}
	return false, nil
}
