package v2data

import (
	"fmt"
	"io"
	"net/netip"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	geoWireBufSize         = 32 << 10
	maxGeoCountryCodeBytes = 4096
	maxGeoGroupDepth       = 10000
)

// WalkGeoEntries visits the top-level entries of a GeoIPList or GeoSiteList
// without decoding the whole list. The callback receives each entry's
// country_code and the raw entry message, which aliases data.
func WalkGeoEntries(data []byte, fn func(countryCode string, raw []byte) error) error {
	for len(data) > 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return fmt.Errorf("invalid geodata protobuf tag: %w", protowire.ParseError(n))
		}
		data = data[n:]
		if num == 1 && typ == protowire.BytesType {
			raw, m := protowire.ConsumeBytes(data)
			if m < 0 {
				return fmt.Errorf("invalid geodata protobuf entry: %w", protowire.ParseError(m))
			}
			code, err := geoEntryCountryCode(raw)
			if err != nil {
				return err
			}
			if err := fn(code, raw); err != nil {
				return err
			}
			data = data[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, data)
		if m < 0 {
			return fmt.Errorf("invalid geodata protobuf value: %w", protowire.ParseError(m))
		}
		data = data[m:]
	}
	return nil
}

func geoEntryCountryCode(raw []byte) (string, error) {
	var code string
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return "", fmt.Errorf("invalid geodata entry protobuf tag: %w", protowire.ParseError(n))
		}
		raw = raw[n:]
		if num == 1 && typ == protowire.BytesType {
			value, m := protowire.ConsumeBytes(raw)
			if m < 0 {
				return "", fmt.Errorf("invalid geodata country code: %w", protowire.ParseError(m))
			}
			if !utf8.Valid(value) {
				return "", fmt.Errorf("invalid UTF-8 in geodata country code")
			}
			code = string(value)
			raw = raw[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, raw)
		if m < 0 {
			return "", fmt.Errorf("invalid geodata entry protobuf value: %w", protowire.ParseError(m))
		}
		raw = raw[m:]
	}
	return code, nil
}

// GeoEntrySpan identifies one top-level entry payload inside a GeoIPList or
// GeoSiteList. Offset and Length bound the entry message in the scanned
// source; the payload itself is not buffered by IndexGeoEntries.
type GeoEntrySpan struct {
	CountryCode string
	Offset      int64
	Length      int64
}

// IndexGeoEntries scans a GeoIPList or GeoSiteList from r without buffering
// entry payloads. It validates the wire framing and country codes of every
// entry, and reports each entry's payload bounds.
func IndexGeoEntries(r io.ReaderAt, size int64, fn func(GeoEntrySpan) error) error {
	if size < 0 {
		return fmt.Errorf("invalid geodata size %d", size)
	}
	c := newWireCursor(r, 0, size)
	for c.remaining() > 0 {
		num, typ, err := c.readTag()
		if err != nil {
			return fmt.Errorf("invalid geodata protobuf tag: %w", err)
		}
		if num == 1 && typ == protowire.BytesType {
			length, err := c.readLength()
			if err != nil {
				return fmt.Errorf("invalid geodata protobuf entry: %w", err)
			}
			offset, end := c.off, c.end
			c.end = offset + length
			code, err := scanGeoCountryCode(c)
			c.end = end
			if err != nil {
				return err
			}
			if err := fn(GeoEntrySpan{CountryCode: code, Offset: offset, Length: length}); err != nil {
				return err
			}
			continue
		}
		if err := c.skipValue(num, typ, 0); err != nil {
			return fmt.Errorf("invalid geodata protobuf value: %w", err)
		}
	}
	return nil
}

func scanGeoCountryCode(c *wireCursor) (string, error) {
	var code string
	for c.remaining() > 0 {
		num, typ, err := c.readTag()
		if err != nil {
			return "", fmt.Errorf("invalid geodata entry protobuf tag: %w", err)
		}
		if num == 1 && typ == protowire.BytesType {
			n, err := c.readLength()
			if err != nil {
				return "", fmt.Errorf("invalid geodata country code: %w", err)
			}
			if n > maxGeoCountryCodeBytes {
				return "", fmt.Errorf("geodata country code exceeds %d bytes", maxGeoCountryCodeBytes)
			}
			buf := make([]byte, n)
			if err := c.readFull(buf); err != nil {
				return "", fmt.Errorf("invalid geodata country code: %w", err)
			}
			if !utf8.Valid(buf) {
				return "", fmt.Errorf("invalid UTF-8 in geodata country code")
			}
			code = string(buf)
			continue
		}
		if err := c.skipValue(num, typ, 0); err != nil {
			return "", fmt.Errorf("invalid geodata entry protobuf value: %w", err)
		}
	}
	return code, nil
}

// ScanGeoIPEntry validates one GeoIP entry payload, checking the wire encoding
// of every CIDR. When collect is true the decoded prefixes are returned in
// entry order; otherwise no per-CIDR slice is built.
func ScanGeoIPEntry(r io.ReaderAt, offset, length int64, collect bool) ([]netip.Prefix, error) {
	c := newWireCursor(r, offset, offset+length)
	var prefixes []netip.Prefix
	index := 0
	for c.remaining() > 0 {
		num, typ, err := c.readTag()
		if err != nil {
			return nil, fmt.Errorf("invalid geoip entry protobuf tag: %w", err)
		}
		if num == 2 && typ == protowire.BytesType {
			n, err := c.readLength()
			if err != nil {
				return nil, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
			}
			end := c.end
			c.end = c.off + n
			prefix, err := scanGeoCIDR(c, index)
			c.end = end
			if err != nil {
				return nil, err
			}
			if collect {
				prefixes = append(prefixes, prefix)
			}
			index++
			continue
		}
		if err := c.skipValue(num, typ, 0); err != nil {
			return nil, fmt.Errorf("invalid geoip entry protobuf value: %w", err)
		}
	}
	return prefixes, nil
}

func scanGeoCIDR(c *wireCursor, index int) (netip.Prefix, error) {
	var ipBuf [16]byte
	ipLen := -1
	ipTooLong := false
	var bits uint32
	for c.remaining() > 0 {
		num, typ, err := c.readTag()
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
		}
		switch {
		case num == 1 && typ == protowire.BytesType:
			n, err := c.readLength()
			if err != nil {
				return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
			}
			if n > int64(len(ipBuf)) {
				ipTooLong = true
				if err := c.skip(n); err != nil {
					return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
				}
				continue
			}
			if err := c.readFull(ipBuf[:n]); err != nil {
				return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
			}
			ipLen = int(n)
			ipTooLong = false
		case num == 2 && typ == protowire.VarintType:
			v, err := c.readUvarint()
			if err != nil {
				return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
			}
			// The generated decoder stores uint32 fields with a plain conversion.
			bits = uint32(v)
		default:
			if err := c.skipValue(num, typ, 0); err != nil {
				return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %w", index, err)
			}
		}
	}
	if ipTooLong {
		return netip.Prefix{}, fmt.Errorf("invalid ip data at index #%d: ip is too long", index)
	}
	if ipLen < 0 {
		return netip.Prefix{}, fmt.Errorf("missing ip data at index #%d", index)
	}
	ip, ok := netip.AddrFromSlice(ipBuf[:ipLen])
	if !ok {
		return netip.Prefix{}, fmt.Errorf("invalid ip data at index #%d: %s", index, ipBuf[:ipLen])
	}
	prefix := netip.PrefixFrom(ip, int(bits))
	if !prefix.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid cidr data at index #%d: %s/%d", index, ip, bits)
	}
	return prefix, nil
}

// wireCursor reads protobuf wire fields from a bounded region of an
// io.ReaderAt through a fixed-size scratch buffer.
type wireCursor struct {
	r     io.ReaderAt
	off   int64
	end   int64
	buf   [geoWireBufSize]byte
	bufAt int64
	bufN  int
}

func newWireCursor(r io.ReaderAt, start, end int64) *wireCursor {
	return &wireCursor{r: r, off: start, end: end, bufAt: -1}
}

func (c *wireCursor) remaining() int64 {
	return c.end - c.off
}

func (c *wireCursor) fill() error {
	if c.off >= c.end {
		return io.ErrUnexpectedEOF
	}
	n := c.end - c.off
	if n > int64(len(c.buf)) {
		n = int64(len(c.buf))
	}
	read, err := c.r.ReadAt(c.buf[:n], c.off)
	if read > 0 {
		c.bufAt = c.off
		c.bufN = read
	}
	if read == int(n) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func (c *wireCursor) readByte() (byte, error) {
	if c.off >= c.end {
		return 0, io.ErrUnexpectedEOF
	}
	if c.off < c.bufAt || c.off >= c.bufAt+int64(c.bufN) {
		if err := c.fill(); err != nil {
			return 0, err
		}
	}
	b := c.buf[c.off-c.bufAt]
	c.off++
	return b, nil
}

func (c *wireCursor) readFull(p []byte) error {
	for len(p) > 0 {
		if c.off >= c.end {
			return io.ErrUnexpectedEOF
		}
		if c.off < c.bufAt || c.off >= c.bufAt+int64(c.bufN) {
			if err := c.fill(); err != nil {
				return err
			}
		}
		start := c.off - c.bufAt
		avail := min(c.bufAt+int64(c.bufN), c.end) - c.off
		n := copy(p, c.buf[start:start+avail])
		c.off += int64(n)
		p = p[n:]
	}
	return nil
}

func (c *wireCursor) skip(n int64) error {
	if n < 0 || n > c.remaining() {
		return io.ErrUnexpectedEOF
	}
	c.off += n
	return nil
}

func (c *wireCursor) readUvarint() (uint64, error) {
	var x uint64
	for i := 0; i < 10; i++ {
		b, err := c.readByte()
		if err != nil {
			return 0, err
		}
		if b < 0x80 {
			if i == 9 && b > 1 {
				return 0, fmt.Errorf("varint overflows a 64-bit integer")
			}
			return x | uint64(b)<<(7*i), nil
		}
		x |= uint64(b&0x7f) << (7 * i)
	}
	return 0, fmt.Errorf("varint overflows a 64-bit integer")
}

func (c *wireCursor) readTag() (protowire.Number, protowire.Type, error) {
	v, err := c.readUvarint()
	if err != nil {
		return 0, 0, err
	}
	num := v >> 3
	if num < uint64(protowire.MinValidNumber) || num > uint64(protowire.MaxValidNumber) {
		return 0, 0, fmt.Errorf("invalid field number %d", num)
	}
	return protowire.Number(num), protowire.Type(v & 7), nil
}

func (c *wireCursor) readLength() (int64, error) {
	v, err := c.readUvarint()
	if err != nil {
		return 0, err
	}
	if v > uint64(c.remaining()) {
		return 0, fmt.Errorf("length %d exceeds remaining %d bytes", v, c.remaining())
	}
	return int64(v), nil
}

func (c *wireCursor) skipValue(num protowire.Number, typ protowire.Type, depth int) error {
	switch typ {
	case protowire.VarintType:
		_, err := c.readUvarint()
		return err
	case protowire.Fixed32Type:
		return c.skip(4)
	case protowire.Fixed64Type:
		return c.skip(8)
	case protowire.BytesType:
		n, err := c.readLength()
		if err != nil {
			return err
		}
		return c.skip(n)
	case protowire.StartGroupType:
		if depth >= maxGeoGroupDepth {
			return fmt.Errorf("group nesting exceeds %d", maxGeoGroupDepth)
		}
		for {
			inner, innerType, err := c.readTag()
			if err != nil {
				return err
			}
			if innerType == protowire.EndGroupType {
				if inner != num {
					return fmt.Errorf("mismatched end group %d for group %d", inner, num)
				}
				return nil
			}
			if err := c.skipValue(inner, innerType, depth+1); err != nil {
				return err
			}
		}
	case protowire.EndGroupType:
		return fmt.Errorf("unexpected end group %d", num)
	default:
		return fmt.Errorf("invalid wire type %d", typ)
	}
}
