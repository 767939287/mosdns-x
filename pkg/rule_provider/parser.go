package rule_provider

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pmkol/mosdns-x/pkg/matcher/netlist"
	"gopkg.in/yaml.v3"
)

const (
	maxRuleData = 128 << 20
	maxYAMLData = 8 << 20
	maxRules    = 2_000_000
	maxRuleSize = 4096
)

type Metadata struct {
	Domains  []string
	IPs      []netip.Addr
	ClientIP netip.Addr
}

type RuleSet struct {
	count      int
	domains    domainNode
	keywords   []string
	regexps    []*regexp.Regexp
	ips        [2]*netlist.List
	sourceIPs  [2]*netlist.List
	mrsDomains *mrsDomainSet
	ranges     []ipRange
	matchAll   bool
}

type domainNode struct {
	children map[string]*domainNode
	exact    bool
	suffix   bool
}

func Parse(behavior, format string, data []byte) (*RuleSet, error) {
	return parseWithLimit(behavior, format, data, maxRuleData)
}

func parseWithLimit(behavior, format string, data []byte, limit int64) (*RuleSet, error) {
	if limit <= 0 || limit > maxRuleData {
		limit = maxRuleData
	}
	switch behavior {
	case "domain", "ipcidr", "classical":
	default:
		return nil, fmt.Errorf("unsupported rule behavior %q", behavior)
	}
	if format == "" {
		format = "yaml"
	}
	switch format {
	case "yaml", "text", "mrs":
	default:
		return nil, fmt.Errorf("unsupported rule format %q", format)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("rule data exceeds %d bytes", limit)
	}
	if format == "mrs" {
		return parseMRS(behavior, data, limit)
	}
	r := &RuleSet{}
	insert := func(line string) error {
		if r.count >= maxRules || len(line) > maxRuleSize {
			return fmt.Errorf("rule count or length exceeds limit")
		}
		var err error
		switch behavior {
		case "domain":
			err = r.addDomain(line)
		case "ipcidr":
			err = r.addPrefix(line, false, false)
		case "classical":
			err = r.addClassical(line)
		}
		if err != nil {
			return fmt.Errorf("rule %d %q: %w", r.count+1, line, err)
		}
		r.count++
		return nil
	}
	var err error
	if format == "yaml" {
		err = parseYAML(data, insert)
	} else {
		scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
		scanner.Buffer(make([]byte, 4096), maxRuleSize+1)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			if err = insert(line); err != nil {
				return nil, err
			}
		}
		if err == nil {
			err = scanner.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	for _, lists := range [][2]*netlist.List{r.ips, r.sourceIPs} {
		for _, list := range lists {
			if list != nil {
				list.Sort()
			}
		}
	}
	return r, nil
}

func parseYAML(data []byte, insert func(string) error) error {
	if len(data) > maxYAMLData {
		return fmt.Errorf("YAML rule data exceeds %d bytes; use text or mrs for larger sets", maxYAMLData)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return fmt.Errorf("decode rule YAML: %w", err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("rule YAML must contain a payload mapping")
	}
	var payload *yaml.Node
	mapping := doc.Content[0]
	for i := 0; i < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value != "payload" || payload != nil {
			return fmt.Errorf("rule YAML only accepts one payload field")
		}
		payload = mapping.Content[i+1]
	}
	if payload == nil || payload.Kind != yaml.SequenceNode || len(payload.Content) > maxRules {
		return fmt.Errorf("payload must be a string list within the rule count limit")
	}
	for _, entry := range payload.Content {
		if entry.Kind != yaml.ScalarNode || entry.Tag != "!!str" {
			return fmt.Errorf("payload entries must be strings")
		}
		if err := insert(entry.Value); err != nil {
			return err
		}
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("rule YAML must contain exactly one document")
	}
	return nil
}

func domainParts(pattern string, wildcard bool) ([]string, error) {
	if pattern == "" || len(pattern) > maxRuleSize || !utf8.ValidString(pattern) {
		return nil, fmt.Errorf("invalid domain pattern")
	}
	parts := strings.Split(strings.ToLower(pattern), ".")
	for i, label := range parts {
		if wildcard && i == 0 && len(parts) > 1 && (label == "" || label == "+") {
			continue
		}
		if wildcard && label == "*" {
			continue
		}
		if label == "" {
			return nil, fmt.Errorf("empty domain label")
		}
		for _, c := range label {
			if !unicode.IsLetter(c) && !unicode.IsNumber(c) && c != '-' && c != '_' {
				return nil, fmt.Errorf("invalid domain label %q", label)
			}
		}
	}
	return parts, nil
}

func (r *RuleSet) addDomain(pattern string) error {
	parts, err := domainParts(pattern, true)
	if err != nil {
		return err
	}
	n := &r.domains
	start := 0
	if parts[0] == "+" || parts[0] == "" {
		start = 1
	}
	for i := len(parts) - 1; i >= start; i-- {
		if n.children == nil {
			n.children = make(map[string]*domainNode)
		}
		child := n.children[parts[i]]
		if child == nil {
			child = &domainNode{}
			n.children[parts[i]] = child
		}
		n = child
	}
	if start == 0 || parts[0] == "+" {
		n.exact = true
	}
	if start == 1 {
		n.suffix = true
	}
	return nil
}

func (n *domainNode) match(parts []string, index int) bool {
	if index < 0 {
		return n.exact
	}
	if n.suffix {
		return true
	}
	if child := n.children[parts[index]]; child != nil && child.match(parts, index-1) {
		return true
	}
	child := n.children["*"]
	return child != nil && child.match(parts, index-1)
}

func (r *RuleSet) addPrefix(value string, source, ipv6Only bool) error {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return err
	}
	if ipv6Only && !prefix.Addr().Is6() {
		return fmt.Errorf("IP-CIDR6 requires an IPv6 prefix")
	}
	list := &r.ips
	if source {
		list = &r.sourceIPs
	}
	family := 0
	if prefix.Addr().Is6() {
		family = 1
	}
	if list[family] == nil {
		list[family] = netlist.NewList()
	}
	list[family].Append(prefix)
	return nil
}

func (r *RuleSet) addClassical(line string) error {
	kind, value, found := strings.Cut(line, ",")
	kind = strings.ToUpper(strings.TrimSpace(kind))
	if kind == "MATCH" {
		if found {
			return fmt.Errorf("MATCH does not accept a policy or arguments")
		}
		r.matchAll = true
		return nil
	}
	if !found || strings.TrimSpace(value) == "" {
		return fmt.Errorf("rule requires a payload")
	}
	value = strings.TrimSpace(value)
	switch kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		if _, err := domainParts(value, false); err != nil {
			return err
		}
		if kind == "DOMAIN-SUFFIX" {
			value = "+." + value
		}
		return r.addDomain(value)
	case "DOMAIN-KEYWORD":
		if strings.Contains(value, ",") {
			return fmt.Errorf("DOMAIN-KEYWORD does not accept a policy or arguments")
		}
		r.keywords = append(r.keywords, strings.ToLower(value))
		return nil
	case "DOMAIN-REGEX":
		// RE2 rejects regexp2-only constructs instead of risking unbounded backtracking.
		expr, err := regexp.Compile("(?i)" + value)
		if err != nil {
			return fmt.Errorf("DOMAIN-REGEX requires RE2 syntax: %w", err)
		}
		r.regexps = append(r.regexps, expr)
		return nil
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
		fields := strings.Split(value, ",")
		if len(fields) > 2 || (len(fields) == 2 && strings.TrimSpace(fields[1]) != "no-resolve") {
			return fmt.Errorf("IP rule only accepts optional no-resolve")
		}
		return r.addPrefix(strings.TrimSpace(fields[0]), kind == "SRC-IP-CIDR", kind == "IP-CIDR6")
	default:
		return fmt.Errorf("unsupported DNS rule type %q", kind)
	}
}

func (r *RuleSet) Match(meta Metadata) bool {
	if r == nil {
		return false
	}
	if r.matchAll {
		return true
	}
	for _, name := range meta.Domains {
		if r.MatchDomain(name) {
			return true
		}
	}
	for _, ip := range meta.IPs {
		if r.MatchIP(ip) {
			return true
		}
	}
	return matchIPLists(r.sourceIPs, meta.ClientIP)
}

func matchIPLists(lists [2]*netlist.List, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	family := 0
	if ip.Is6() {
		family = 1
	}
	if lists[family] == nil {
		return false
	}
	matched, _ := lists[family].Contains(ip)
	return matched
}

func (r *RuleSet) MatchDomain(name string) bool {
	if r == nil {
		return false
	}
	if r.matchAll {
		return true
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	parts, err := domainParts(name, false)
	if err != nil {
		return false
	}
	if r.domains.match(parts, len(parts)-1) || (r.mrsDomains != nil && r.mrsDomains.match(name)) {
		return true
	}
	for _, keyword := range r.keywords {
		if strings.Contains(name, keyword) {
			return true
		}
	}
	for _, expr := range r.regexps {
		if expr.MatchString(name) {
			return true
		}
	}
	return false
}

func (r *RuleSet) MatchIP(ip netip.Addr) bool {
	if r == nil {
		return false
	}
	if r.matchAll {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	if matchIPLists(r.ips, ip) {
		return true
	}
	return matchRanges(r.ranges, ip)
}

func (r *RuleSet) Len() int {
	if r == nil {
		return 0
	}
	return r.count
}
