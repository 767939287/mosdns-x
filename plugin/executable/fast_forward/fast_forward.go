/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package fastforward

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/bundled_upstream"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/upstream"
	"github.com/pmkol/mosdns-x/pkg/utils"
)

const PluginType = "fast_forward"

const defaultPrimaryTimeout = time.Second

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() interface{} { return new(Args) })
}

var _ coremain.ExecutablePlugin = (*fastForward)(nil)

type fastForward struct {
	*coremain.BP
	args *Args

	upstreamWrappers []bundled_upstream.Upstream
	fallbackWrappers []bundled_upstream.Upstream
	upstreamsCloser  []io.Closer
	primaryTimeout   time.Duration
}

type Args struct {
	Upstream         []*UpstreamConfig `yaml:"upstream"`
	FallbackUpstream []*UpstreamConfig `yaml:"fallback_upstream"`
	PrimaryTimeout   int               `yaml:"primary_timeout"` // milliseconds
	CA               []string          `yaml:"ca"`
}

type UpstreamConfig struct {
	Addr           string `yaml:"addr"` // required
	DialAddr       string `yaml:"dial_addr"`
	Trusted        bool   `yaml:"trusted"`
	Socks5         string `yaml:"socks5"`
	S5Username     string `yaml:"s5_username"`
	S5Password     string `yaml:"s5_password"`
	SoMark         int    `yaml:"so_mark"`
	BindToDevice   string `yaml:"bind_to_device"`
	IdleTimeout    int    `yaml:"idle_timeout"`
	MaxConns       int    `yaml:"max_conns"`
	EnablePipeline bool   `yaml:"enable_pipeline"`
	Bootstrap      string `yaml:"bootstrap"`
	Insecure       bool   `yaml:"insecure"`
	KernelTX       bool   `yaml:"kernel_tx"` // use kernel tls to send data
	KernelRX       bool   `yaml:"kernel_rx"` // use kernel tls to receive data
}

func Init(bp *coremain.BP, args interface{}) (p coremain.Plugin, err error) {
	return newFastForward(bp, args.(*Args))
}

func newFastForward(bp *coremain.BP, args *Args) (*fastForward, error) {
	if len(args.Upstream) == 0 {
		return nil, errors.New("no upstream is configured")
	}

	f := &fastForward{
		BP:             bp,
		args:           args,
		primaryTimeout: time.Duration(args.PrimaryTimeout) * time.Millisecond,
	}
	if len(args.FallbackUpstream) > 0 && f.primaryTimeout <= 0 {
		f.primaryTimeout = defaultPrimaryTimeout
	}

	// rootCAs
	var rootCAs *x509.CertPool
	if len(args.CA) != 0 {
		var err error
		rootCAs, err = utils.LoadCertPool(args.CA)
		if err != nil {
			return nil, fmt.Errorf("failed to load ca: %w", err)
		}
	}

	if err := f.initUpstreams(args.Upstream, &f.upstreamWrappers, rootCAs, true); err != nil {
		f.closeUpstreams()
		return nil, err
	}
	if err := f.initUpstreams(args.FallbackUpstream, &f.fallbackWrappers, rootCAs, false); err != nil {
		f.closeUpstreams()
		return nil, err
	}

	return f, nil
}

func (f *fastForward) initUpstreams(cfgs []*UpstreamConfig, dst *[]bundled_upstream.Upstream, rootCAs *x509.CertPool, firstTrusted bool) error {
	for i, c := range cfgs {
		if len(c.Addr) == 0 {
			return errors.New("missing server addr")
		}

		if strings.HasPrefix(c.Addr, "udpme://") {
			u := newUDPME(c.Addr[8:], c.Trusted)
			u.displayAddr = sanitizeUpstreamAddr(c.Addr)
			if firstTrusted && i == 0 {
				u.trusted = true
			}
			*dst = append(*dst, u)
			continue
		}

		opt := &upstream.Opt{
			DialAddr:       c.DialAddr,
			Socks5:         c.Socks5,
			S5Username:     c.S5Username,
			S5Password:     c.S5Password,
			SoMark:         c.SoMark,
			BindToDevice:   c.BindToDevice,
			IdleTimeout:    time.Duration(c.IdleTimeout) * time.Second,
			MaxConns:       c.MaxConns,
			EnablePipeline: c.EnablePipeline,
			Bootstrap:      c.Bootstrap,
			Insecure:       c.Insecure,
			RootCAs:        rootCAs,
			KernelTX:       c.KernelTX,
			KernelRX:       c.KernelRX,
			Logger:         f.BP.L(),
		}

		u, err := upstream.NewUpstream(c.Addr, opt)
		if err != nil {
			return fmt.Errorf("failed to init upstream: %w", err)
		}

		w := &upstreamWrapper{
			address: sanitizeUpstreamAddr(c.Addr),
			trusted: c.Trusted,
			u:       u,
		}

		if firstTrusted && i == 0 { // Set first primary upstream as trusted upstream.
			w.trusted = true
		}

		*dst = append(*dst, w)
		f.upstreamsCloser = append(f.upstreamsCloser, u)
	}
	return nil
}

type upstreamWrapper struct {
	address string
	trusted bool
	u       upstream.Upstream
}

func (u *upstreamWrapper) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	q.Compress = true
	return u.u.ExchangeContext(ctx, q)
}

func (u *upstreamWrapper) Address() string {
	return u.address
}

func (u *upstreamWrapper) Trusted() bool {
	return u.trusted
}

// sanitizeUpstreamAddr returns only scheme://host, dropping userinfo, path and query.
func sanitizeUpstreamAddr(addr string) string {
	if !strings.Contains(addr, "://") {
		addr = "udp://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "udp"
	}
	return scheme + "://" + u.Host
}

func legacyAccept(from bundled_upstream.Upstream, r *dns.Msg) bool {
	return from.Trusted() || r.Rcode == dns.RcodeSuccess
}

func fallbackAccept(_ bundled_upstream.Upstream, r *dns.Msg) bool {
	return r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError
}

// primaryBudget limits how long the primary pool may take, leaving the rest of the
// query deadline for the fallback pool.
func primaryBudget(ctx context.Context, configured time.Duration) time.Duration {
	if configured <= 0 {
		configured = defaultPrimaryTimeout
	}
	if ddl, ok := ctx.Deadline(); ok {
		remaining := time.Until(ddl)
		if remaining <= 0 {
			return 0
		}
		return min(configured, remaining/2)
	}
	return configured
}

// Exec forwards qCtx.Q() to upstreams, and sets qCtx.R().
// qCtx.Status() will be set as
// - handler.ContextStatusResponded: if it received a response.
// - handler.ContextStatusServerFailed: if all upstreams failed.
func (f *fastForward) Exec(ctx context.Context, qCtx *query_context.Context, next executable_seq.ExecutableChainNode) error {
	err := f.exec(ctx, qCtx)
	if err != nil {
		return err
	}
	return executable_seq.ExecChainNode(ctx, qCtx, next)
}

func (f *fastForward) exec(ctx context.Context, qCtx *query_context.Context) (err error) {
	if len(f.fallbackWrappers) == 0 {
		accept := legacyAccept
		if len(f.upstreamWrappers) == 1 {
			// Preserve the legacy behavior: a single upstream reply is used as-is.
			accept = func(bundled_upstream.Upstream, *dns.Msg) bool { return true }
		}
		r, from, err := bundled_upstream.ExchangeParallelAccept(ctx, qCtx, f.upstreamWrappers, f.L(), accept)
		if err != nil {
			return err
		}
		qCtx.SetResponse(r)
		f.setResponseSource(qCtx, from, false)
		return nil
	}

	primaryCtx, cancel := context.WithTimeout(ctx, primaryBudget(ctx, f.primaryTimeout))
	r, from, primaryErr := bundled_upstream.ExchangeParallelAccept(primaryCtx, qCtx, f.upstreamWrappers, f.L(), fallbackAccept)
	cancel()
	if primaryErr == nil {
		qCtx.SetResponse(r)
		f.setResponseSource(qCtx, from, false)
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	fallbackCtx, cancelFallback := context.WithCancel(ctx)
	defer cancelFallback()
	r, from, err = bundled_upstream.ExchangeParallelAccept(fallbackCtx, qCtx, f.fallbackWrappers, f.L(), fallbackAccept)
	if err != nil {
		return fmt.Errorf("primary upstreams failed: %v; fallback upstreams failed: %w", primaryErr, err)
	}
	qCtx.SetResponse(r)
	f.setResponseSource(qCtx, from, true)
	return nil
}

func (f *fastForward) setResponseSource(qCtx *query_context.Context, from bundled_upstream.Upstream, fallback bool) {
	addr := ""
	if from != nil {
		addr = sanitizeUpstreamAddr(from.Address())
	}
	tag := ""
	if f.BP != nil {
		tag = f.Tag()
	}
	qCtx.SetResponseInfo(query_context.ResponseInfo{
		Upstream:  addr,
		Fallback:  fallback,
		Forwarder: tag,
	})
}

func (f *fastForward) closeUpstreams() {
	for _, u := range f.upstreamsCloser {
		u.Close()
	}
}

func (f *fastForward) Shutdown() error {
	f.closeUpstreams()
	return nil
}
