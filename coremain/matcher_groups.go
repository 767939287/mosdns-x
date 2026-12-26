package coremain

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
	"github.com/pmkol/mosdns-x/pkg/matcher/msg_matcher"
)

type matcherClosers []io.Closer

func (c matcherClosers) Close() error {
	var firstErr error
	for _, closer := range c {
		if err := closer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func splitGeoSelectors(values []string, field string) ([]string, error) {
	selectors := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				return nil, fmt.Errorf("%s contains an empty category", field)
			}
			selectors = append(selectors, part)
		}
	}
	return selectors, nil
}

func (m *Mosdns) NewRuleSetGeoMatcher(ruleSet, geosite, geoip []string, response bool) (matcher executable_seq.Matcher, closer io.Closer, err error) {
	if response && len(geosite) > 0 {
		return nil, nil, errors.New("response_matcher does not support geosite; use cname with geosite selectors instead")
	}
	var matchers []executable_seq.Matcher
	var closers []io.Closer
	defer func() {
		if err != nil {
			for _, c := range closers {
				_ = c.Close()
			}
		}
	}()

	if len(ruleSet) > 0 {
		ruleSetMatcher, err := m.NewRuleSetMatcher(ruleSet, response)
		if err != nil {
			return nil, nil, err
		}
		matchers = append(matchers, ruleSetMatcher)
	}

	if len(geosite) > 0 {
		categories, err := splitGeoSelectors(geosite, "geosite")
		if err != nil {
			return nil, nil, err
		}
		entries := make([]string, len(categories))
		for i, category := range categories {
			entries[i] = "geosite:" + category
		}
		mg, err := domain.BatchLoadDomainProvider(entries, m.dataManager, m.geoSite)
		if err != nil {
			return nil, nil, err
		}
		closers = append(closers, mg)
		if response {
			matchers = append(matchers, msg_matcher.NewCNameMatcher(mg))
		} else {
			matchers = append(matchers, msg_matcher.NewQNameMatcher(mg))
		}
	}

	if len(geoip) > 0 {
		if !response {
			return nil, nil, errors.New("query_matcher does not support geoip; use client_ip or response_matcher")
		}
		categories, err := splitGeoSelectors(geoip, "geoip")
		if err != nil {
			return nil, nil, err
		}
		if m.geoIP == nil {
			return nil, nil, errors.New("geoip is not configured; set geoip-path or geox-url.geoip")
		}
		ipMatcher, err := m.geoIP.NewMatcher(categories)
		if err != nil {
			return nil, nil, err
		}
		closers = append(closers, ipMatcher)
		matchers = append(matchers, msg_matcher.NewAAAAAIPMatcher(ipMatcher))
	}

	if len(matchers) == 0 {
		return nil, nil, nil
	}
	if len(matchers) == 1 {
		matcher = matchers[0]
	} else {
		matcher = executable_seq.OrMatcherGroup(matchers)
	}
	if len(closers) > 0 {
		closer = matcherClosers(closers)
	}
	return matcher, closer, nil
}
