package query_summary

import (
	"context"
	"errors"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"gopkg.in/yaml.v3"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	C "github.com/pmkol/mosdns-x/pkg/query_context"
)

type execFunc func(ctx context.Context, qCtx *C.Context, next executable_seq.ExecutableChainNode) error

func (f execFunc) Exec(ctx context.Context, qCtx *C.Context, next executable_seq.ExecutableChainNode) error {
	return f(ctx, qCtx, next)
}

func newTestQueryContext() *C.Context {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return C.NewContext(q, nil)
}

func TestYAMLConfigInstantiation(t *testing.T) {
	var cfg coremain.Config
	require.NoError(t, yaml.Unmarshal([]byte(`
plugins:
  - tag: my_summary
    type: query_summary
    args:
      msg: my summary
      details: true
`), &cfg))
	require.Len(t, cfg.Plugins, 1)

	p, err := coremain.NewPlugin(&cfg.Plugins[0], zap.NewNop(), nil)
	require.NoError(t, err)
	l, ok := p.(*logger)
	require.True(t, ok)
	require.Equal(t, "my summary", l.args.Msg)
	require.True(t, l.args.Details)
}

func TestExecDetailsLogsSourceAndAnswerIPs(t *testing.T) {
	core, recorded := observer.New(zap.InfoLevel)
	bp := coremain.NewBP("my_summary", PluginType, zap.New(core), nil)
	l := newLogger(bp, &Args{Details: true}).(*logger)

	qCtx := newTestQueryContext()
	q := qCtx.Q()
	r := new(dns.Msg)
	r.SetReply(q)
	r.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{1, 2, 3, 4}},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "target.example.com."},
	}
	qCtx.SetResponse(r)
	qCtx.SetResponseInfo(C.ResponseInfo{
		Upstream:  "udp://1.1.1.1:53",
		Fallback:  true,
		Forwarder: "ff",
	})

	require.NoError(t, l.Exec(context.Background(), qCtx, nil))
	logs := recorded.All()
	require.Len(t, logs, 1)
	m := logs[0].ContextMap()
	require.Equal(t, "upstream", m["resp_source"])
	require.Equal(t, "udp://1.1.1.1:53", m["resp_upstream"])
	require.Equal(t, true, m["resp_fallback"])
	require.Equal(t, "ff", m["resp_forwarder"])
	require.Equal(t, "", m["resp_cache"])
	require.Equal(t, "", m["resp_cache_backend"])
	require.Equal(t, []interface{}{"1.2.3.4", "2001:db8::1"}, m["answer_ips"])
	require.Equal(t, "example.com.", m["qname"])
	require.Equal(t, int64(0), m["resp_rcode"])
}

func TestExecCacheSourceOverridesUpstream(t *testing.T) {
	core, recorded := observer.New(zap.InfoLevel)
	bp := coremain.NewBP("my_summary", PluginType, zap.New(core), nil)
	l := newLogger(bp, &Args{Details: true}).(*logger)

	qCtx := newTestQueryContext()
	qCtx.SetResponse(new(dns.Msg).SetReply(qCtx.Q()))
	qCtx.SetResponseInfo(C.ResponseInfo{Cache: "my_cache", CacheBackend: "memory"})
	require.NoError(t, l.Exec(context.Background(), qCtx, nil))
	logs := recorded.All()
	require.Len(t, logs, 1)
	m := logs[0].ContextMap()
	require.Equal(t, "cache", m["resp_source"])
	require.Equal(t, "", m["resp_upstream"])
	require.Equal(t, false, m["resp_fallback"])
	require.Equal(t, "my_cache", m["resp_cache"])
	require.Equal(t, "memory", m["resp_cache_backend"])
}

func TestExecDefaultsKeepLogFields(t *testing.T) {
	core, recorded := observer.New(zap.InfoLevel)
	bp := coremain.NewBP("my_summary", PluginType, zap.New(core), nil)
	l := newLogger(bp, &Args{}).(*logger)

	qCtx := newTestQueryContext()
	qCtx.SetResponseInfo(C.ResponseInfo{Upstream: "udp://1.1.1.1:53"})
	require.NoError(t, l.Exec(context.Background(), qCtx, nil))
	logs := recorded.All()
	require.Len(t, logs, 1)
	m := logs[0].ContextMap()
	require.Contains(t, m, "uqid")
	require.Contains(t, m, "client")
	require.Contains(t, m, "protocol")
	require.Contains(t, m, "qname")
	require.Contains(t, m, "qtype")
	require.Contains(t, m, "qclass")
	require.Contains(t, m, "resp_rcode")
	require.Contains(t, m, "elapsed")
	require.NotContains(t, m, "resp_source")
	require.NotContains(t, m, "answer_ips")
}

func TestExecMultiQuestionPropagatesError(t *testing.T) {
	core, _ := observer.New(zap.InfoLevel)
	bp := coremain.NewBP("my_summary", PluginType, zap.New(core), nil)
	l := newLogger(bp, &Args{Details: true}).(*logger)

	q := new(dns.Msg)
	q.Question = []dns.Question{
		{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	qCtx := C.NewContext(q, nil)
	wantErr := errors.New("downstream failed")
	next := execFunc(func(context.Context, *C.Context, executable_seq.ExecutableChainNode) error {
		return wantErr
	})
	require.ErrorIs(t, l.Exec(context.Background(), qCtx, executable_seq.WrapExecutable(next)), wantErr)
}
