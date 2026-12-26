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

package query_context

import "sync"

// ResponseInfo describes where the response currently stored in the Context came from.
// Upstream/Cache/Forwarder never contain credentials or URL query parameters.
type ResponseInfo struct {
	// Upstream is the scheme://host of the upstream that produced the response.
	Upstream string
	// Fallback reports whether Upstream belongs to the fallback pool.
	Fallback bool
	// Forwarder is the tag of the forwarding plugin that queried the upstream.
	Forwarder string
	// Cache is the tag of the cache plugin that served the response.
	Cache string
	// CacheBackend is the cache backend that served the response, e.g. "memory" or "redis".
	CacheBackend string
}

type responseInfoState struct {
	mu   sync.RWMutex
	info ResponseInfo
}

// SetResponseInfo replaces the response source information. It is safe for concurrent use.
func (ctx *Context) SetResponseInfo(info ResponseInfo) {
	ctx.responseInfo.mu.Lock()
	ctx.responseInfo.info = info
	ctx.responseInfo.mu.Unlock()
}

// ResponseInfo returns a snapshot of the response source information. It is safe for concurrent use.
func (ctx *Context) ResponseInfo() ResponseInfo {
	ctx.responseInfo.mu.RLock()
	info := ctx.responseInfo.info
	ctx.responseInfo.mu.RUnlock()
	return info
}
