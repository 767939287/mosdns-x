package v2data

import (
	"fmt"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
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
