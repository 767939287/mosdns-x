package bundled_upstream

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type testUpstream struct {
	addr     string
	trusted  bool
	exchange func(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

func (u *testUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	return u.exchange(ctx, q)
}

func (u *testUpstream) Trusted() bool   { return u.trusted }
func (u *testUpstream) Address() string { return u.addr }

func newTestQuery() *query_context.Context {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return query_context.NewContext(q, nil)
}

func reply(rcode int) *dns.Msg {
	r := new(dns.Msg)
	r.SetQuestion("example.com.", dns.TypeA)
	r.Response = true
	r.Rcode = rcode
	return r
}

func onlySuccessOrNXDomain(_ Upstream, r *dns.Msg) bool {
	return r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError
}

func TestExchangeParallelAcceptWaitsForAcceptedResponse(t *testing.T) {
	var started int32
	ready := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var seen []*dns.Msg

	barrier := func(q *dns.Msg) {
		mu.Lock()
		seen = append(seen, q)
		mu.Unlock()
		if atomic.AddInt32(&started, 1) == 2 {
			once.Do(func() { close(ready) })
		}
		<-ready
	}

	servfail := &testUpstream{addr: "udp://1.1.1.1:53", trusted: true, exchange: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
		barrier(q)
		return reply(dns.RcodeServerFailure), nil
	}}
	success := &testUpstream{addr: "udp://2.2.2.2:53", exchange: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
		barrier(q)
		return reply(dns.RcodeSuccess), nil
	}}

	qCtx := newTestQuery()
	r, from, err := ExchangeParallelAccept(context.Background(), qCtx, []Upstream{servfail, success}, zap.NewNop(), onlySuccessOrNXDomain)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, r.Rcode)
	require.Same(t, success, from)

	require.Len(t, seen, 2)
	require.NotSame(t, seen[0], seen[1])
	for _, q := range seen {
		require.NotSame(t, qCtx.Q(), q)
	}
}

func TestExchangeParallelAcceptNXDomain(t *testing.T) {
	refused := &testUpstream{addr: "udp://1.1.1.1:53", trusted: true, exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return reply(dns.RcodeRefused), nil
	}}
	nxdomain := &testUpstream{addr: "udp://2.2.2.2:53", exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return reply(dns.RcodeNameError), nil
	}}

	r, from, err := ExchangeParallelAccept(context.Background(), newTestQuery(), []Upstream{refused, nxdomain}, nil, onlySuccessOrNXDomain)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeNameError, r.Rcode)
	require.Same(t, nxdomain, from)
}

func TestExchangeParallelAcceptAllFailed(t *testing.T) {
	timeout := &testUpstream{addr: "udp://1.1.1.1:53", exchange: func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	servfail := &testUpstream{addr: "udp://2.2.2.2:53", exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return reply(dns.RcodeServerFailure), nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	r, from, err := ExchangeParallelAccept(ctx, newTestQuery(), []Upstream{timeout, servfail}, nil, onlySuccessOrNXDomain)
	require.Error(t, err)
	require.Nil(t, r)
	require.Nil(t, from)
}

func TestExchangeParallelLegacyBehavior(t *testing.T) {
	// Legacy ExchangeParallel accepts any rcode from a trusted upstream.
	trustedServfail := &testUpstream{addr: "udp://1.1.1.1:53", trusted: true, exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return reply(dns.RcodeServerFailure), nil
	}}
	slowSuccess := &testUpstream{addr: "udp://2.2.2.2:53", exchange: func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
		}
		return reply(dns.RcodeSuccess), nil
	}}
	r, err := ExchangeParallel(context.Background(), newTestQuery(), []Upstream{trustedServfail, slowSuccess}, nil)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeServerFailure, r.Rcode)

	// With a single upstream the legacy path returns its reply as-is.
	untrustedNXDomain := &testUpstream{addr: "udp://3.3.3.3:53", exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return reply(dns.RcodeNameError), nil
	}}
	r, err = ExchangeParallel(context.Background(), newTestQuery(), []Upstream{untrustedNXDomain}, nil)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeNameError, r.Rcode)

	// With multiple upstreams an untrusted non-NOERROR reply is rejected.
	untrustedRefused := &testUpstream{addr: "udp://5.5.5.5:53", exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return reply(dns.RcodeRefused), nil
	}}
	r, err = ExchangeParallel(context.Background(), newTestQuery(), []Upstream{untrustedNXDomain, untrustedRefused}, nil)
	require.ErrorIs(t, err, ErrAllFailed)
	require.Nil(t, r)

	errTest := errors.New("boom")
	failing := &testUpstream{addr: "udp://4.4.4.4:53", exchange: func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return nil, errTest
	}}
	r, err = ExchangeParallel(context.Background(), newTestQuery(), []Upstream{failing}, nil)
	require.ErrorIs(t, err, errTest)
	require.Nil(t, r)
}
