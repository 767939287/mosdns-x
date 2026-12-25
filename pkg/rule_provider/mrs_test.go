package rule_provider

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func mrsFixture(t *testing.T, behavior byte, count int64, body []byte) []byte {
	t.Helper()
	var raw bytes.Buffer
	raw.Write([]byte{'M', 'R', 'S', 1, behavior})
	binary.Write(&raw, binary.BigEndian, count)
	binary.Write(&raw, binary.BigEndian, int64(0))
	raw.Write(body)
	return compressMRSFixture(t, raw.Bytes())
}

func compressMRSFixture(t *testing.T, raw []byte) []byte {
	t.Helper()
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1024))
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	return encoder.EncodeAll(raw, nil)
}

func domainMRSBody(patterns ...string) []byte {
	type node struct {
		children map[byte]*node
		terminal bool
	}
	root := &node{}
	for _, pattern := range patterns {
		n := root
		runes := []rune(pattern)
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		for _, label := range []byte(string(runes)) {
			if n.children == nil {
				n.children = map[byte]*node{}
			}
			if n.children[label] == nil {
				n.children[label] = &node{}
			}
			n = n.children[label]
		}
		n.terminal = true
	}
	var leaves, bitmap []uint64
	set := func(words *[]uint64, bit int, value bool) {
		for len(*words) <= bit/64 {
			*words = append(*words, 0)
		}
		if value {
			(*words)[bit/64] |= uint64(1) << uint(bit%64)
		}
	}
	var labels []byte
	queue := []*node{root}
	bit := 0
	for index := 0; index < len(queue); index++ {
		n := queue[index]
		set(&leaves, index, n.terminal)
		var chars []int
		for c := range n.children {
			chars = append(chars, int(c))
		}
		sort.Ints(chars)
		for _, c := range chars {
			labels = append(labels, byte(c))
			queue = append(queue, n.children[byte(c)])
			set(&bitmap, bit, false)
			bit++
		}
		set(&bitmap, bit, true)
		bit++
	}
	var raw bytes.Buffer
	raw.WriteByte(1)
	for _, words := range [][]uint64{leaves, bitmap} {
		binary.Write(&raw, binary.BigEndian, int64(len(words)))
		binary.Write(&raw, binary.BigEndian, words)
	}
	binary.Write(&raw, binary.BigEndian, int64(len(labels)))
	raw.Write(labels)
	return raw.Bytes()
}

func ipMRSBody(pairs ...[2]string) []byte {
	var raw bytes.Buffer
	raw.WriteByte(1)
	binary.Write(&raw, binary.BigEndian, int64(len(pairs)))
	for _, pair := range pairs {
		for _, value := range pair {
			address := netip.MustParseAddr(value).As16()
			raw.Write(address[:])
		}
	}
	return raw.Bytes()
}

func TestMRSDomainFixture(t *testing.T) {
	body := domainMRSBody("exact.example", "suffix.example", "+.suffix.example", "*.single.example", "+.only.example", "www.*.middle.example", "例子.测试")
	r, err := Parse("domain", "mrs", mrsFixture(t, 0, 6, body))
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 6 || r.mrsDomains == nil {
		t.Fatal("MRS count or compact representation lost")
	}
	for _, name := range []string{"EXACT.EXAMPLE.", "suffix.example", "a.suffix.example", "a.b.suffix.example", "a.single.example", "a.only.example", "a.b.only.example", "www.a.middle.example", "例子.测试"} {
		if !r.MatchDomain(name) {
			t.Errorf("expected match for %q", name)
		}
	}
	for _, name := range []string{"a.exact.example", "single.example", "a.b.single.example", "only.example", "www.a.b.middle.example", "other.example"} {
		if r.MatchDomain(name) {
			t.Errorf("unexpected match for %q", name)
		}
	}
}

func TestMRSIPFixture(t *testing.T) {
	body := ipMRSBody([2]string{"192.0.2.0", "192.0.2.255"}, [2]string{"::1", "::2"}, [2]string{"2001:db8::", "2001:db8::ffff"})
	r, err := Parse("ipcidr", "mrs", mrsFixture(t, 1, 3, body))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"192.0.2.0", "192.0.2.255", "::ffff:192.0.2.1", "::1", "2001:db8::1234"} {
		if !r.MatchIP(netip.MustParseAddr(name)) {
			t.Errorf("expected match for %s", name)
		}
	}
	for _, name := range []string{"192.0.3.0", "::", "::3", "2001:db9::"} {
		if r.MatchIP(netip.MustParseAddr(name)) {
			t.Errorf("unexpected match for %s", name)
		}
	}
}

func TestMRSTruncationRejected(t *testing.T) {
	for _, behavior := range []string{"domain", "ipcidr"} {
		code, body := byte(0), domainMRSBody("example.com")
		if behavior == "ipcidr" {
			code, body = 1, ipMRSBody([2]string{"192.0.2.0", "192.0.2.255"})
		}
		fixture := mrsFixture(t, code, 1, body)
		for length := 0; length < len(fixture); length++ {
			if _, err := Parse(behavior, "mrs", fixture[:length]); err == nil {
				t.Fatalf("%s accepted truncated compressed length %d", behavior, length)
			}
		}
		for length := 0; length < len(body); length++ {
			if _, err := Parse(behavior, "mrs", mrsFixture(t, code, 1, body[:length])); err == nil {
				t.Fatalf("%s accepted truncated body length %d", behavior, length)
			}
		}
	}
}

func TestMRSBoundsAndMalformedBodies(t *testing.T) {
	word := func(value int64) []byte {
		var raw bytes.Buffer
		binary.Write(&raw, binary.BigEndian, value)
		return raw.Bytes()
	}
	validDomain := domainMRSBody("example.com")
	badBitmap := bytes.Clone(validDomain)
	badBitmap[9] |= 1 // Root cannot be terminal.
	cases := []struct {
		name, behavior string
		fixture        []byte
	}{
		{"wrong-behavior", "ipcidr", mrsFixture(t, 0, 1, validDomain)},
		{"negative-count", "domain", mrsFixture(t, 0, -1, validDomain)},
		{"count-bomb", "domain", mrsFixture(t, 0, maxRules+1, validDomain)},
		{"bitmap-bomb", "domain", mrsFixture(t, 0, 1, append([]byte{1}, word(math.MaxInt64)...))},
		{"negative-bitmap", "domain", mrsFixture(t, 0, 1, append([]byte{1}, word(-1)...))},
		{"range-bomb", "ipcidr", mrsFixture(t, 1, 1, append([]byte{1}, word(math.MaxInt64)...))},
		{"invalid-body-version", "domain", mrsFixture(t, 0, 1, append([]byte{2}, validDomain[1:]...))},
		{"trailing-data", "domain", mrsFixture(t, 0, 1, append(bytes.Clone(validDomain), 1))},
		{"terminal-root", "domain", mrsFixture(t, 0, 1, badBitmap)},
		{"reversed-range", "ipcidr", mrsFixture(t, 1, 1, ipMRSBody([2]string{"192.0.2.255", "192.0.2.0"}))},
		{"mixed-family-range", "ipcidr", mrsFixture(t, 1, 1, ipMRSBody([2]string{"192.0.2.0", "2001:db8::"}))},
		{"overlap", "ipcidr", mrsFixture(t, 1, 2, ipMRSBody([2]string{"192.0.2.0", "192.0.2.255"}, [2]string{"192.0.2.128", "192.0.3.0"}))},
		{"bare-plus", "domain", mrsFixture(t, 0, 1, domainMRSBody("+"))},
		{"partial-star", "domain", mrsFixture(t, 0, 1, domainMRSBody("a*.example"))},
		{"misplaced-plus", "domain", mrsFixture(t, 0, 1, domainMRSBody("a.+.example"))},
		{"empty-label", "domain", mrsFixture(t, 0, 1, domainMRSBody("a..example"))},
		{"too-deep", "domain", mrsFixture(t, 0, 1, domainMRSBody(strings.Repeat("a", maxRuleSize+1)))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.behavior, "mrs", tc.fixture); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	for _, offset := range []int{0, 3} {
		var raw bytes.Buffer
		raw.Write([]byte{'M', 'R', 'S', 1, 0})
		binary.Write(&raw, binary.BigEndian, int64(1))
		binary.Write(&raw, binary.BigEndian, int64(math.MaxInt64))
		raw.Bytes()[offset] = 0
		if _, err := Parse("domain", "mrs", compressMRSFixture(t, raw.Bytes())); err == nil {
			t.Fatal("bad header or extra length accepted")
		}
	}
}

func TestUpstreamMRSFixtures(t *testing.T) {
	// MetaCubeX/meta-rules-dat: geo/geosite/115.mrs de92a85f; geo/geoip/telegram.mrs fb30975e.
	fixtures := []struct {
		behavior, encoded, text string
	}{
		{"domain", "KLUv/QQANQUAEgslKZApATCSnbTcjI8kWzY07ucm/q+zWeplLvUlT4OHFYnyPIhwqkvKlaQPiEYj3ohH+3j7xuPTxz/v+/v0v38ymM/3mU8eUt61PF9nJSyNwjGxXUuC2NrIuVViqwwSkwhOPlBeN7s2UtCyu4lGAKEcd60VqKo6qKpEa60BqCrDQAOEcQ+SiIoIRd6dcte4BeVxC4GASQUASkq8OsfWJMBCLpnTAr76YMs=", "+.115.com\n+.115cdn.com\n+.115cdn.net\n+.115cloud.cn\n+.115cloud.com\n+.115cloud.net\n+.115img.com\n+.115meta.com\n+.115vod.com\n+.116cd.cn\n+.116cd.com\n+.116cd.net\n+.anxia.com\n+.sq.cc"},
		{"ipcidr", "KLUv/UQAXgAVBACkBE1SUwEBAAwAAAoAAP//W2nAwf9sBAAX/zgAO/9foUAAT/+VmqAAr/+5TJcA/yABBnwE6P8gAQso8jwAPT8/KgrygAAAKgrygP//HCBQw8g8YJfgpu2o82C2IOJ5rRSjHEb4AYHZERyWSQ6TCYfLmIzl0YMTOQxiIZciQelgDAwOzA2wmg==", "91.105.192.0/23\n91.108.4.0/22\n91.108.8.0/21\n91.108.16.0/21\n91.108.56.0/22\n95.161.64.0/20\n149.154.160.0/20\n185.76.151.0/24\n2001:67c:4e8::/48\n2001:b28:f23c::/47\n2001:b28:f23f::/48\n2a0a:f280::/32"},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.behavior, func(t *testing.T) {
			data, err := base64.StdEncoding.DecodeString(fixture.encoded)
			if err != nil {
				t.Fatal(err)
			}
			mrs, err := Parse(fixture.behavior, "mrs", data)
			if err != nil {
				t.Fatal(err)
			}
			text, err := Parse(fixture.behavior, "text", []byte(fixture.text))
			if err != nil || text.Len() != mrs.Len() {
				t.Fatalf("text/mrs count differs: %v, %d/%d", err, text.Len(), mrs.Len())
			}
			for _, line := range strings.Split(fixture.text, "\n") {
				if fixture.behavior == "domain" {
					name := strings.TrimPrefix(line, "+.")
					for _, sample := range []string{name, "child." + name, "deep.child." + name, "not" + name} {
						if mrs.MatchDomain(sample) != text.MatchDomain(sample) {
							t.Errorf("text/mrs mismatch: %s", sample)
						}
					}
				} else {
					prefix := netip.MustParsePrefix(line)
					for _, ip := range []netip.Addr{prefix.Addr(), prefix.Addr().Next(), prefix.Addr().Prev()} {
						if mrs.MatchIP(ip) != text.MatchIP(ip) {
							t.Errorf("text/mrs mismatch: %s", ip)
						}
					}
				}
			}
		})
	}
}

func TestMRSProviderDecodedLimit(t *testing.T) {
	body := domainMRSBody(strings.Repeat("a", 1500))
	fixture := mrsFixture(t, 0, 1, body)
	if len(fixture) >= 1024 {
		t.Fatal("fixture must be compressed below provider limit")
	}
	if _, err := parseWithLimit("domain", "mrs", fixture, 1024); err == nil {
		t.Fatal("decoded MRS exceeded provider limit")
	}
}
