package cache

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/cache/mem_cache"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type execFunc func(ctx context.Context, qCtx *query_context.Context, next executable_seq.ExecutableChainNode) error

func (f execFunc) Exec(ctx context.Context, qCtx *query_context.Context, next executable_seq.ExecutableChainNode) error {
	return f(ctx, qCtx, next)
}

func newTestCachePlugin() *cachePlugin {
	return &cachePlugin{
		BP:          coremain.NewBP("test_cache", PluginType, zap.NewNop(), nil),
		args:        &Args{Size: 16},
		backend:     mem_cache.NewMemCache(16, 0),
		backendName: "memory",
		queryTotal:  prometheus.NewCounter(prometheus.CounterOpts{Name: "test_query_total"}),
		hitTotal:    prometheus.NewCounter(prometheus.CounterOpts{Name: "test_hit_total"}),
		lazyHitTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "test_lazy_hit_total",
		}),
	}
}

func newTestQueryContext() *query_context.Context {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return query_context.NewContext(q, nil)
}

func TestCacheHitOverridesResponseSource(t *testing.T) {
	c := newTestCachePlugin()
	defer c.Shutdown()

	upstreamInfo := query_context.ResponseInfo{
		Upstream:  "udp://1.1.1.1:53",
		Forwarder: "ff",
	}
	var nextCalls atomic.Int32
	next := execFunc(func(_ context.Context, qCtx *query_context.Context, _ executable_seq.ExecutableChainNode) error {
		nextCalls.Add(1)
		q := qCtx.Q()
		r := new(dns.Msg)
		r.SetReply(q)
		r.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(1, 2, 3, 4),
		}}
		qCtx.SetResponse(r)
		qCtx.SetResponseInfo(upstreamInfo)
		return nil
	})

	missCtx := newTestQueryContext()
	require.NoError(t, c.Exec(context.Background(), missCtx, executable_seq.WrapExecutable(next)))
	require.Equal(t, upstreamInfo, missCtx.ResponseInfo())
	require.Equal(t, int32(1), nextCalls.Load())

	hitCtx := newTestQueryContext()
	require.NoError(t, c.Exec(context.Background(), hitCtx, executable_seq.WrapExecutable(next)))
	require.Equal(t, int32(1), nextCalls.Load())
	require.NotNil(t, hitCtx.R())
	require.Equal(t, dns.RcodeSuccess, hitCtx.R().Rcode)
	require.Equal(t, query_context.ResponseInfo{
		Cache:        "test_cache",
		CacheBackend: "memory",
	}, hitCtx.ResponseInfo())
}

func TestCacheLazyUpdateDoesNotShareResponseInfo(t *testing.T) {
	c := newTestCachePlugin()
	defer c.Shutdown()

	qCtx := newTestQueryContext()
	want := query_context.ResponseInfo{Upstream: "udp://1.1.1.1:53", Forwarder: "ff"}
	qCtx.SetResponseInfo(want)

	next := execFunc(func(_ context.Context, lazyCtx *query_context.Context, _ executable_seq.ExecutableChainNode) error {
		lazyCtx.SetResponseInfo(query_context.ResponseInfo{Cache: "lazy_cache", CacheBackend: "memory"})
		q := lazyCtx.Q()
		r := new(dns.Msg)
		r.SetReply(q)
		r.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(1, 2, 3, 4),
		}}
		lazyCtx.SetResponse(r)
		return nil
	})

	c.doLazyUpdate("lazy-key", qCtx, executable_seq.WrapExecutable(next))
	require.Eventually(t, func() bool { return c.backend.Len() > 0 }, time.Second, 10*time.Millisecond)
	require.Equal(t, want, qCtx.ResponseInfo())
}
