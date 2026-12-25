package rule_provider

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

type ipRange struct {
	from netip.Addr
	to   netip.Addr
}

type mrsDomainSet struct {
	leaves   []uint64
	labels   []byte
	children []uint32
}

func parseMRS(behavior string, data []byte, limit int64) (*RuleSet, error) {
	if behavior == "classical" {
		return nil, fmt.Errorf("mrs only supports domain and ipcidr behavior")
	}
	decoder, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(uint64(max(limit, 1024))))
	if err != nil {
		return nil, fmt.Errorf("open mrs zstd: %w", err)
	}
	defer decoder.Close()
	decoded, err := io.ReadAll(io.LimitReader(decoder, limit+1))
	if err != nil {
		return nil, fmt.Errorf("decode mrs zstd: %w", err)
	}
	if int64(len(decoded)) > limit {
		return nil, fmt.Errorf("mrs decoded data exceeds %d bytes", limit)
	}
	reader := bytes.NewReader(decoded)
	var header [5]byte
	if _, err = io.ReadFull(reader, header[:]); err != nil {
		return nil, fmt.Errorf("read mrs header: %w", err)
	}
	wantBehavior := byte(0)
	if behavior == "ipcidr" {
		wantBehavior = 1
	}
	if !bytes.Equal(header[:4], []byte{'M', 'R', 'S', 1}) || header[4] != wantBehavior {
		return nil, fmt.Errorf("invalid mrs version or behavior")
	}
	count, err := readMRSLength(reader, maxRules, 0)
	if err != nil {
		return nil, fmt.Errorf("read mrs count: %w", err)
	}
	extra, err := readMRSLength(reader, maxRuleData, 1)
	if err != nil {
		return nil, fmt.Errorf("read mrs extra: %w", err)
	}
	if _, err = reader.Seek(int64(extra), io.SeekCurrent); err != nil {
		return nil, err
	}
	r := &RuleSet{count: count}
	if behavior == "domain" {
		r.mrsDomains, err = readMRSDomains(reader)
	} else {
		r.ranges, err = readMRSRanges(reader)
	}
	if err != nil {
		return nil, err
	}
	if reader.Len() != 0 {
		return nil, fmt.Errorf("unexpected trailing mrs data")
	}
	return r, nil
}

func readMRSLength(reader *bytes.Reader, limit, elementSize int) (int, error) {
	var length int64
	if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
		return 0, err
	}
	if length < 0 || length > int64(limit) || (elementSize > 0 && length > int64(reader.Len()/elementSize)) {
		return 0, fmt.Errorf("invalid mrs length %d", length)
	}
	return int(length), nil
}

func readMRSVersion(reader *bytes.Reader) error {
	version, err := reader.ReadByte()
	if err != nil {
		return err
	}
	if version != 1 {
		return fmt.Errorf("unsupported mrs body version %d", version)
	}
	return nil
}

func readMRSWords(reader *bytes.Reader) ([]uint64, error) {
	length, err := readMRSLength(reader, maxRuleData/8, 8)
	if err != nil {
		return nil, err
	}
	if length == 0 {
		return nil, fmt.Errorf("empty mrs bitmap")
	}
	words := make([]uint64, length)
	if err := binary.Read(reader, binary.BigEndian, words); err != nil {
		return nil, err
	}
	return words, nil
}

func readMRSDomains(reader *bytes.Reader) (*mrsDomainSet, error) {
	if err := readMRSVersion(reader); err != nil {
		return nil, err
	}
	leaves, err := readMRSWords(reader)
	if err != nil {
		return nil, fmt.Errorf("read mrs leaves: %w", err)
	}
	bitmap, err := readMRSWords(reader)
	if err != nil {
		return nil, fmt.Errorf("read mrs label bitmap: %w", err)
	}
	length, err := readMRSLength(reader, maxRuleData/8, 1)
	if err != nil || length == 0 {
		return nil, fmt.Errorf("invalid mrs labels length: %v", err)
	}
	nodes := length + 1
	if len(leaves) != (nodes+63)/64 || len(bitmap) != (2*nodes-1+63)/64 {
		return nil, fmt.Errorf("mrs bitmap dimensions do not match labels")
	}
	labels := make([]byte, length)
	if _, err := io.ReadFull(reader, labels); err != nil {
		return nil, err
	}
	children := make([]uint32, nodes+1)
	bitIndex, edgeIndex := 0, 0
	for node := 0; node < nodes; node++ {
		children[node] = uint32(edgeIndex)
		for bitIndex < 2*nodes-1 && !mrsBit(bitmap, bitIndex) {
			if edgeIndex >= length || edgeIndex+1 <= node {
				return nil, fmt.Errorf("invalid mrs tree topology")
			}
			if edgeIndex > int(children[node]) && labels[edgeIndex] <= labels[edgeIndex-1] {
				return nil, fmt.Errorf("mrs child labels must be sorted and unique")
			}
			edgeIndex++
			bitIndex++
		}
		if bitIndex >= 2*nodes-1 || !mrsBit(bitmap, bitIndex) {
			return nil, fmt.Errorf("truncated mrs tree bitmap")
		}
		bitIndex++
	}
	children[nodes] = uint32(edgeIndex)
	if edgeIndex != length || bitIndex != 2*nodes-1 || mrsBit(leaves, 0) || !mrsPaddingZero(leaves, nodes) || !mrsPaddingZero(bitmap, bitIndex) {
		return nil, fmt.Errorf("invalid mrs tree bitmap")
	}
	// Bound path depth before any recursive matching can consume the tree.
	depths := make([]uint16, nodes)
	for node := 0; node < nodes; node++ {
		if depths[node] >= maxRuleSize {
			return nil, fmt.Errorf("mrs domain exceeds length limit")
		}
		for edge := children[node]; edge < children[node+1]; edge++ {
			depths[edge+1] = depths[node] + 1
			label := labels[edge]
			previous := byte(0)
			if node > 0 {
				previous = labels[node-1]
			}
			child := edge + 1
			switch label {
			case '+':
				if previous != '.' || depths[node] < 2 || children[child] != children[child+1] || !mrsBit(leaves, int(child)) {
					return nil, fmt.Errorf("invalid mrs suffix wildcard")
				}
			case '*':
				if previous != 0 && previous != '.' {
					return nil, fmt.Errorf("invalid mrs label wildcard")
				}
				for next := children[child]; next < children[child+1]; next++ {
					if labels[next] != '.' {
						return nil, fmt.Errorf("invalid mrs partial wildcard")
					}
				}
			case '.':
				if previous == 0 || previous == '.' || mrsBit(leaves, int(child)) {
					return nil, fmt.Errorf("invalid mrs domain separator")
				}
			default:
				if label < utf8.RuneSelf && !(label >= 'a' && label <= 'z') && !(label >= '0' && label <= '9') && label != '-' && label != '_' {
					return nil, fmt.Errorf("invalid mrs domain byte %d", label)
				}
			}
		}
		if children[node] == children[node+1] && !mrsBit(leaves, node) {
			return nil, fmt.Errorf("nonterminal mrs leaf")
		}
	}
	return &mrsDomainSet{leaves: leaves, labels: labels, children: children}, nil
}

func mrsBit(words []uint64, index int) bool {
	return words[index/64]&(uint64(1)<<uint(index%64)) != 0
}

func mrsPaddingZero(words []uint64, used int) bool {
	return used%64 == 0 || words[len(words)-1]>>uint(used%64) == 0
}

func (set *mrsDomainSet) match(name string) bool {
	runes := []rune(name)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	reversed := string(runes)
	var visit func(uint32, int) bool
	visit = func(node uint32, index int) bool {
		if index == len(reversed) {
			return mrsBit(set.leaves, int(node))
		}
		for edge := set.children[node]; edge < set.children[node+1]; edge++ {
			label := set.labels[edge]
			switch label {
			case '+':
				return true
			case '*':
				end := index
				for end < len(reversed) && reversed[end] != '.' {
					_, size := utf8.DecodeRuneInString(reversed[end:])
					end += size
				}
				if end > index && visit(edge+1, end) {
					return true
				}
			default:
				if label == reversed[index] && visit(edge+1, index+1) {
					return true
				}
			}
		}
		return false
	}
	return visit(0, 0)
}

func readMRSRanges(reader *bytes.Reader) ([]ipRange, error) {
	if err := readMRSVersion(reader); err != nil {
		return nil, err
	}
	length, err := readMRSLength(reader, maxRules, 32)
	if err != nil || length == 0 {
		return nil, fmt.Errorf("invalid mrs range count: %v", err)
	}
	ranges := make([]ipRange, length)
	for i := range ranges {
		var addresses [32]byte
		if _, err := io.ReadFull(reader, addresses[:]); err != nil {
			return nil, err
		}
		from := netip.AddrFrom16([16]byte(addresses[:16])).Unmap()
		to := netip.AddrFrom16([16]byte(addresses[16:])).Unmap()
		if from.Is4() != to.Is4() || from.Compare(to) > 0 || (i > 0 && ranges[i-1].to.Compare(from) >= 0) {
			return nil, fmt.Errorf("mrs ranges must be valid, sorted and nonoverlapping")
		}
		ranges[i] = ipRange{from: from, to: to}
	}
	return ranges, nil
}

func matchRanges(ranges []ipRange, ip netip.Addr) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].from.Compare(ip) > 0 })
	return i > 0 && ranges[i-1].from.Is4() == ip.Is4() && ranges[i-1].to.Compare(ip) >= 0
}
