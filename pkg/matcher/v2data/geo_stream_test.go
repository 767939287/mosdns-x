package v2data

import (
	"testing"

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
