package query_context

import (
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func newTestContext() *Context {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return NewContext(q, nil)
}

func TestResponseInfoCopyIndependent(t *testing.T) {
	qCtx := newTestContext()
	orig := ResponseInfo{Upstream: "udp://1.1.1.1:53", Fallback: true, Forwarder: "ff"}
	qCtx.SetResponseInfo(orig)

	cp := qCtx.Copy()
	cp.SetResponseInfo(ResponseInfo{Cache: "cache", CacheBackend: "memory"})

	require.Equal(t, orig, qCtx.ResponseInfo())
	require.Equal(t, ResponseInfo{Cache: "cache", CacheBackend: "memory"}, cp.ResponseInfo())
}

func TestResponseInfoConcurrent(t *testing.T) {
	qCtx := newTestContext()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				qCtx.SetResponseInfo(ResponseInfo{Upstream: "udp://1.1.1.1:53", Forwarder: "ff"})
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				info := qCtx.ResponseInfo()
				require.NotEqual(t, "cache", info.Cache)
			}
		}()
	}
	wg.Wait()
}

func TestContextCopyCarriesResponseInfo(t *testing.T) {
	qCtx := newTestContext()
	want := ResponseInfo{Upstream: "udp://1.1.1.1:53", Fallback: true, Forwarder: "ff"}
	qCtx.SetResponseInfo(want)
	require.Equal(t, want, qCtx.Copy().ResponseInfo())
}
