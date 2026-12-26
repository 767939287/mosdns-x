package v2data

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestWalkGeoEntries(t *testing.T) {
	data, err := proto.Marshal(&GeoIPList{Entry: []*GeoIP{
		{CountryCode: "CN", Cidr: []*CIDR{{Ip: []byte{1, 1, 1, 0}, Prefix: 24}}},
		{CountryCode: "", Cidr: []*CIDR{{Ip: []byte{2, 2, 2, 0}, Prefix: 24}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	err = WalkGeoEntries(data, func(code string, raw []byte) error {
		codes = append(codes, code)
		entry := new(GeoIP)
		return proto.Unmarshal(raw, entry)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 2 || codes[0] != "CN" || codes[1] != "" {
		t.Fatalf("codes = %v", codes)
	}
	if err := WalkGeoEntries([]byte{0xff}, func(string, []byte) error { return nil }); err == nil {
		t.Fatal("malformed data was accepted")
	}
}

func TestScanGeoIPEntryWireSemantics(t *testing.T) {
	cidrField := func(ip []byte, prefix uint64) []byte {
		cidr := protowire.AppendTag(nil, 1, protowire.BytesType)
		cidr = protowire.AppendBytes(cidr, ip)
		cidr = protowire.AppendTag(cidr, 2, protowire.VarintType)
		cidr = protowire.AppendVarint(cidr, prefix)
		entry := protowire.AppendTag(nil, 2, protowire.BytesType)
		return protowire.AppendBytes(entry, cidr)
	}
	scan := func(entry []byte) (string, error) {
		prefixes, err := ScanGeoIPEntry(bytes.NewReader(entry), 0, int64(len(entry)), true)
		if err != nil {
			return "", err
		}
		if len(prefixes) != 1 {
			t.Fatalf("prefixes = %v", prefixes)
		}
		return prefixes[0].String(), nil
	}

	// uint32 prefix fields wrap like the generated decoder.
	got, err := scan(cidrField([]byte{1, 1, 1, 0}, 1<<32+24))
	if err != nil || got != "1.1.1.0/24" {
		t.Fatalf("wrapped prefix = %q, err = %v", got, err)
	}
	if _, err := scan(cidrField([]byte{1, 1, 1, 0}, 33)); err == nil {
		t.Fatal("out-of-range prefix was accepted")
	}
	if _, err := scan(cidrField(make([]byte, 17), 24)); err == nil {
		t.Fatal("17-byte ip was accepted")
	}
	noIP := protowire.AppendTag(nil, 2, protowire.VarintType)
	noIP = protowire.AppendVarint(noIP, 24)
	noIPEntry := protowire.AppendTag(nil, 2, protowire.BytesType)
	noIPEntry = protowire.AppendBytes(noIPEntry, noIP)
	if _, err := scan(noIPEntry); err == nil {
		t.Fatal("cidr without ip was accepted")
	}
	cidr := protowire.AppendBytes([]byte{0x0a}, []byte{1, 1, 1, 0})
	cidr = protowire.AppendBytes(append(cidr, 0x0a), make([]byte, 17))
	if _, err := scan(protowire.AppendBytes([]byte{0x12}, cidr)); err == nil {
		t.Fatal("oversized last ip field was accepted")
	}
	overflowTag := protowire.AppendVarint(nil, (1<<32+2)<<3|2)
	if _, err := scan(append(overflowTag, cidrField([]byte{1, 1, 1, 0}, 24)[1:]...)); err == nil {
		t.Fatal("overflowed field number was accepted")
	}

	data, err := proto.Marshal(&GeoIPList{Entry: []*GeoIP{
		{CountryCode: "CN", Cidr: []*CIDR{{Ip: []byte{1, 1, 1, 0}, Prefix: 24}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := IndexGeoEntries(bytes.NewReader(data), int64(len(data)), func(GeoEntrySpan) error { return nil }); err != nil {
		t.Fatalf("valid data rejected: %v", err)
	}
	if err := IndexGeoEntries(bytes.NewReader(data), int64(len(data)-1), func(GeoEntrySpan) error { return nil }); err == nil {
		t.Fatal("truncated data was accepted")
	}
}
