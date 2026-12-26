package fastforward

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/bundled_upstream"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type mockUpstream struct {
	addr     string
	trusted  bool
	calls    atomic.Int32
	exchange func(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

func (u *mockUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	u.calls.Add(1)
	return u.exchange(ctx, q)
}

func (u *mockUpstream) Trusted() bool   { return u.trusted }
func (u *mockUpstream) Address() string { return u.addr }

func mockReply(rcode int) *dns.Msg {
	r := new(dns.Msg)
	r.Response = true
	r.Rcode = rcode
	return r
}

func newTestContext() *query_context.Context {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return query_context.NewContext(q, nil)
}

func newTestFastForward(primary, fallback []bundled_upstream.Upstream, timeout time.Duration) *fastForward {
	return &fastForward{
		BP:               coremain.NewBP("test_ff", PluginType, zap.NewNop(), nil),
		upstreamWrappers: primary,
		fallbackWrappers: fallback,
		primaryTimeout:   timeout,
	}
}

func constUpstream(addr string, trusted bool, rcode int) *mockUpstream {
	return &mockUpstream{addr: addr, trusted: trusted, exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return mockReply(rcode), nil
	}}
}

func TestExecPrimarySuccessRecordsSource(t *testing.T) {
	primary := constUpstream("https://user:secret@1.1.1.1:443/dns-query?token=abc", false, dns.RcodeSuccess)
	fallback := constUpstream("udp://2.2.2.2:53", false, dns.RcodeSuccess)
	f := newTestFastForward([]bundled_upstream.Upstream{primary}, []bundled_upstream.Upstream{fallback}, time.Second)

	qCtx := newTestContext()
	require.NoError(t, f.exec(context.Background(), qCtx))
	require.Equal(t, dns.RcodeSuccess, qCtx.R().Rcode)
	require.Equal(t, int32(0), fallback.calls.Load())

	info := qCtx.ResponseInfo()
	require.Equal(t, "https://1.1.1.1:443", info.Upstream)
	require.False(t, info.Fallback)
	require.Equal(t, "test_ff", info.Forwarder)
	require.Empty(t, info.Cache)
}

func TestExecPrimaryNXDomainAccepted(t *testing.T) {
	primary := constUpstream("udp://1.1.1.1:53", false, dns.RcodeNameError)
	fallback := constUpstream("udp://2.2.2.2:53", false, dns.RcodeSuccess)
	f := newTestFastForward([]bundled_upstream.Upstream{primary}, []bundled_upstream.Upstream{fallback}, time.Second)

	qCtx := newTestContext()
	require.NoError(t, f.exec(context.Background(), qCtx))
	require.Equal(t, dns.RcodeNameError, qCtx.R().Rcode)
	require.Equal(t, int32(0), fallback.calls.Load())
	info := qCtx.ResponseInfo()
	require.Equal(t, "udp://1.1.1.1:53", info.Upstream)
	require.False(t, info.Fallback)
}

func TestExecPrimaryFailureFallsBack(t *testing.T) {
	tests := []struct {
		name    string
		rcode   int
		timeout bool
	}{
		{name: "servfail", rcode: dns.RcodeServerFailure},
		{name: "refused", rcode: dns.RcodeRefused},
		{name: "timeout", timeout: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := &mockUpstream{addr: "udp://1.1.1.1:53", trusted: true}
			if tt.timeout {
				primary.exchange = func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			} else {
				primary.exchange = func(context.Context, *dns.Msg) (*dns.Msg, error) {
					return mockReply(tt.rcode), nil
				}
			}
			fallback := constUpstream("udp://2.2.2.2:53", false, dns.RcodeSuccess)
			f := newTestFastForward([]bundled_upstream.Upstream{primary}, []bundled_upstream.Upstream{fallback}, 20*time.Millisecond)

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			qCtx := newTestContext()
			require.NoError(t, f.exec(ctx, qCtx))
			require.Equal(t, dns.RcodeSuccess, qCtx.R().Rcode)
			require.Equal(t, int32(1), fallback.calls.Load())

			info := qCtx.ResponseInfo()
			require.Equal(t, "udp://2.2.2.2:53", info.Upstream)
			require.True(t, info.Fallback)
			require.Equal(t, "test_ff", info.Forwarder)
		})
	}
}

func TestExecWaitsForPrimarySuccessOverSERVFAIL(t *testing.T) {
	first := constUpstream("udp://1.1.1.1:53", true, dns.RcodeServerFailure)
	second := &mockUpstream{addr: "udp://3.3.3.3:53", exchange: func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return mockReply(dns.RcodeSuccess), nil
	}}
	fallback := constUpstream("udp://2.2.2.2:53", false, dns.RcodeSuccess)
	f := newTestFastForward([]bundled_upstream.Upstream{first, second}, []bundled_upstream.Upstream{fallback}, time.Second)

	qCtx := newTestContext()
	require.NoError(t, f.exec(context.Background(), qCtx))
	require.Equal(t, dns.RcodeSuccess, qCtx.R().Rcode)
	require.Equal(t, int32(0), fallback.calls.Load())
	info := qCtx.ResponseInfo()
	require.Equal(t, "udp://3.3.3.3:53", info.Upstream)
	require.False(t, info.Fallback)
}

func TestExecAllUpstreamsFail(t *testing.T) {
	primary := constUpstream("udp://1.1.1.1:53", false, dns.RcodeServerFailure)
	fallback := constUpstream("udp://2.2.2.2:53", false, dns.RcodeRefused)
	f := newTestFastForward([]bundled_upstream.Upstream{primary}, []bundled_upstream.Upstream{fallback}, time.Second)

	qCtx := newTestContext()
	require.Error(t, f.exec(context.Background(), qCtx))
	require.Nil(t, qCtx.R())
	require.Equal(t, int32(1), primary.calls.Load())
	require.Equal(t, int32(1), fallback.calls.Load())
	require.Equal(t, query_context.ResponseInfo{}, qCtx.ResponseInfo())
}

func TestExecNoFallbackLegacyBehavior(t *testing.T) {
	t.Run("single untrusted reply used as-is", func(t *testing.T) {
		primary := constUpstream("udp://1.1.1.1:53", false, dns.RcodeRefused)
		f := newTestFastForward([]bundled_upstream.Upstream{primary}, nil, 0)

		qCtx := newTestContext()
		require.NoError(t, f.exec(context.Background(), qCtx))
		require.Equal(t, dns.RcodeRefused, qCtx.R().Rcode)
		info := qCtx.ResponseInfo()
		require.Equal(t, "udp://1.1.1.1:53", info.Upstream)
		require.False(t, info.Fallback)
	})

	t.Run("trusted first upstream SERVFAIL accepted", func(t *testing.T) {
		first := constUpstream("udp://1.1.1.1:53", true, dns.RcodeServerFailure)
		second := &mockUpstream{addr: "udp://3.3.3.3:53", exchange: func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
			}
			return mockReply(dns.RcodeSuccess), nil
		}}
		f := newTestFastForward([]bundled_upstream.Upstream{first, second}, nil, 0)

		qCtx := newTestContext()
		require.NoError(t, f.exec(context.Background(), qCtx))
		require.Equal(t, dns.RcodeServerFailure, qCtx.R().Rcode)
		require.Equal(t, "udp://1.1.1.1:53", qCtx.ResponseInfo().Upstream)
	})
}

func TestPrimaryBudget(t *testing.T) {
	require.Equal(t, time.Second, primaryBudget(context.Background(), 0))
	require.Equal(t, time.Second, primaryBudget(context.Background(), -1))
	require.Equal(t, 250*time.Millisecond, primaryBudget(context.Background(), 250*time.Millisecond))

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	budget := primaryBudget(ctx, time.Second)
	require.Greater(t, budget, time.Duration(0))
	require.LessOrEqual(t, budget, 50*time.Millisecond)

	longCtx, longCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer longCancel()
	require.Equal(t, time.Second, primaryBudget(longCtx, time.Second))
}

func TestSanitizeUpstreamAddr(t *testing.T) {
	require.Equal(t, "https://dns.example:443", sanitizeUpstreamAddr("https://user:pass@dns.example:443/dns-query?token=secret"))
	require.Equal(t, "udp://1.1.1.1:53", sanitizeUpstreamAddr("1.1.1.1:53"))
	require.Equal(t, "udpme://1.1.1.1:53", sanitizeUpstreamAddr("udpme://1.1.1.1:53"))
	require.Equal(t, "tls://[2001:db8::1]:853", sanitizeUpstreamAddr("tls://[2001:db8::1]:853"))
}

func TestYAMLConfigInstantiation(t *testing.T) {
	var cfg coremain.Config
	require.NoError(t, yaml.Unmarshal([]byte(`
plugins:
  - tag: my_ff
    type: fast_forward
    args:
      upstream:
        - addr: udp://127.0.0.1:53
      fallback_upstream:
        - addr: udp://127.0.0.1:54
      primary_timeout: 250
`), &cfg))
	require.Len(t, cfg.Plugins, 1)

	p, err := coremain.NewPlugin(&cfg.Plugins[0], zap.NewNop(), nil)
	require.NoError(t, err)
	f, ok := p.(*fastForward)
	require.True(t, ok)
	defer f.Shutdown()
	require.Equal(t, 250*time.Millisecond, f.primaryTimeout)
	require.Len(t, f.upstreamWrappers, 1)
	require.Len(t, f.fallbackWrappers, 1)
}

func TestNewFastForwardFallbackConfig(t *testing.T) {
	args := &Args{
		Upstream:         []*UpstreamConfig{{Addr: "udp://127.0.0.1:53"}},
		FallbackUpstream: []*UpstreamConfig{{Addr: "udp://127.0.0.1:54"}},
	}
	f, err := newFastForward(coremain.NewBP("ff", PluginType, zap.NewNop(), nil), args)
	require.NoError(t, err)
	defer f.Shutdown()
	require.Equal(t, time.Second, f.primaryTimeout)
	require.Len(t, f.upstreamWrappers, 1)
	require.Len(t, f.fallbackWrappers, 1)

	args.PrimaryTimeout = 200
	f2, err := newFastForward(coremain.NewBP("ff2", PluginType, zap.NewNop(), nil), args)
	require.NoError(t, err)
	defer f2.Shutdown()
	require.Equal(t, 200*time.Millisecond, f2.primaryTimeout)

	noFallback := &Args{Upstream: []*UpstreamConfig{{Addr: "udp://127.0.0.1:53"}}}
	f3, err := newFastForward(coremain.NewBP("ff3", PluginType, zap.NewNop(), nil), noFallback)
	require.NoError(t, err)
	defer f3.Shutdown()
	require.Equal(t, time.Duration(0), f3.primaryTimeout)
	require.Empty(t, f3.fallbackWrappers)

	badFallback := &Args{
		Upstream:         []*UpstreamConfig{{Addr: "udp://127.0.0.1:53"}},
		FallbackUpstream: []*UpstreamConfig{{}},
	}
	_, err = newFastForward(coremain.NewBP("ff4", PluginType, zap.NewNop(), nil), badFallback)
	require.Error(t, err)
}
