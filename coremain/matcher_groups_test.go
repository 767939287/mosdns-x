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
	"google.golang.org/protobuf/proto"

	"github.com/pmkol/mosdns-x/pkg/data_provider"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
	"github.com/pmkol/mosdns-x/pkg/matcher/elem"
	"github.com/pmkol/mosdns-x/pkg/matcher/msg_matcher"
	"github.com/pmkol/mosdns-x/pkg/matcher/netlist"
	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/rule_provider"
)

func TestNewRuleSetGeoMatcher(t *testing.T) {
	dir := t.TempDir()
	geoSiteData, err := proto.Marshal(&v2data.GeoSiteList{Entry: []*v2data.GeoSite{
		{CountryCode: "CN", Domain: []*v2data.Domain{{Type: v2data.Domain_Full, Value: "cn.test"}}},
		{CountryCode: "ADS", Domain: []*v2data.Domain{{Type: v2data.Domain_Full, Value: "ads.test"}}},
		{CountryCode: "ATTR", Domain: []*v2data.Domain{
			{Type: v2data.Domain_Domain, Value: "suffix.test", Attribute: []*v2data.Domain_Attribute{{Key: "a"}, {Key: "b"}}},
			{Type: v2data.Domain_Full, Value: "only-a.test", Attribute: []*v2data.Domain_Attribute{{Key: "a"}}},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	geoSitePath := filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(geoSitePath, geoSiteData, 0600); err != nil {
		t.Fatal(err)
	}
	geoSite, err := domain.NewGeoSite(geoSitePath, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer geoSite.Close()

	geoIPData, err := proto.Marshal(&v2data.GeoIPList{Entry: []*v2data.GeoIP{{
		CountryCode: "CN",
		Cidr:        []*v2data.CIDR{{Ip: []byte{1, 1, 1, 0}, Prefix: 24}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	geoIPPath := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(geoIPPath, geoIPData, 0600); err != nil {
		t.Fatal(err)
	}
	geoIP, err := netlist.NewGeoIP(geoIPPath, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer geoIP.Close()

	ruleProviders, err := rule_provider.NewManager(zap.NewNop(), map[string]rule_provider.Config{
		"domains": {Type: "inline", Behavior: "domain", Payload: []string{"+.example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ruleProviders.Close()

	m := &Mosdns{
		logger:        zap.NewNop(),
		dataManager:   data_provider.NewDataManager(),
		geoSite:       geoSite,
		geoIP:         geoIP,
		ruleProviders: ruleProviders,
	}

	queryMatcher, queryCloser, err := m.NewRuleSetGeoMatcher([]string{"domains"}, []string{"cn, ads"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer queryCloser.Close()
	responseMatcher, responseCloser, err := m.NewRuleSetGeoMatcher([]string{"domains"}, nil, []string{"cn"}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer responseCloser.Close()
	attrMatcher, attrCloser, err := m.NewRuleSetGeoMatcher(nil, []string{"attr@a@b"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer attrCloser.Close()
	mixedMatcher, mixedCloser, err := m.NewRuleSetGeoMatcher(nil, []string{"cn, !ads"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer mixedCloser.Close()
	if err := geoSite.Seal(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		want bool
	}{
		{"www.example.com.", true},
		{"cn.test.", true},
		{"ads.test.", true},
		{"miss.test.", false},
	} {
		qCtx := newTestQueryContext("unrelated.test.", nil)
		qCtx.Q().Question = []dns.Question{{Name: tc.name, Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		got, err := queryMatcher.Match(context.Background(), qCtx)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("query %s = %v, want %v", tc.name, got, tc.want)
		}
	}

	qtypeGroup := []executable_seq.Matcher{
		queryMatcher,
		msg_matcher.NewQTypeMatcher(elem.NewIntMatcher([]int{int(dns.TypeAAAA)})),
	}
	for _, tc := range []struct {
		qname string
		qtype uint16
		want  bool
	}{
		{"www.example.com.", dns.TypeA, false},
		{"www.example.com.", dns.TypeAAAA, true},
		{"miss.test.", dns.TypeAAAA, false},
	} {
		qCtx := newTestQueryContext(tc.qname, nil)
		qCtx.Q().Question[0].Qtype = tc.qtype
		got, err := executable_seq.LogicalAndMatcherGroup(context.Background(), qCtx, qtypeGroup)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("AND group %s/%d = %v, want %v", tc.qname, tc.qtype, got, tc.want)
		}
	}

	for _, tc := range []struct {
		name    string
		qname   string
		matcher executable_seq.Matcher
		want    bool
	}{
		{"attr hit", "www.suffix.test.", attrMatcher, true},
		{"attr partial", "only-a.test.", attrMatcher, false},
		{"attr missing", "cn.test.", attrMatcher, false},
		{"mixed cn", "cn.test.", mixedMatcher, true},
		{"mixed negated ads", "ads.test.", mixedMatcher, false},
	} {
		qCtx := newTestQueryContext(tc.qname, nil)
		got, err := tc.matcher.Match(context.Background(), qCtx)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		name    string
		answers []dns.RR
		want    bool
	}{
		{"rule set", []dns.RR{&dns.CNAME{Target: "www.example.com."}}, true},
		{"cname not matched", []dns.RR{&dns.CNAME{Target: "cn.test."}}, false},
		{"geoip", []dns.RR{&dns.A{A: net.ParseIP("1.1.1.1")}}, true},
		{"no answer", nil, false},
	} {
		qCtx := newTestQueryContext("unrelated.test.", tc.answers)
		got, err := responseMatcher.Match(context.Background(), qCtx)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("response %s = %v, want %v", tc.name, got, tc.want)
		}
	}

	if _, _, err := m.NewRuleSetGeoMatcher(nil, nil, []string{"cn"}, false); err == nil {
		t.Fatal("query geoip matcher was accepted")
	}
	if _, _, err := (&Mosdns{}).NewRuleSetGeoMatcher(nil, nil, []string{"cn"}, true); err == nil {
		t.Fatal("geoip matcher without geoip data was accepted")
	}
	if _, _, err := m.NewRuleSetGeoMatcher(nil, []string{"cn,"}, nil, false); err == nil {
		t.Fatal("empty geosite category was accepted")
	}
	if _, _, err := m.NewRuleSetGeoMatcher(nil, []string{"cn"}, nil, true); err == nil {
		t.Fatal("response geosite selector was accepted")
	}
}

func newTestQueryContext(qname string, answers []dns.RR) *query_context.Context {
	q := new(dns.Msg)
	q.SetQuestion(qname, dns.TypeA)
	qCtx := query_context.NewContext(q, query_context.NewRequestMeta(netip.MustParseAddr("198.51.100.4")))
	if answers != nil {
		r := new(dns.Msg)
		r.SetReply(q)
		r.Answer = answers
		qCtx.SetResponse(r)
	}
	return qCtx
}
