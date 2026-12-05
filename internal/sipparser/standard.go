package sipparser

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"calltelemetry/internal/evaluation"
	"github.com/emiago/sipgo/sip"
)

type Options struct {
	CallerSources []string `json:"caller_sources"`
	CalledSources []string `json:"called_sources"`
	DomainSources []string `json:"domain_sources"`
}

type standard struct {
	options Options
}

func NewStandard(raw json.RawMessage) (Parser, error) {
	options := Options{
		CallerSources: []string{"from"},
		CalledSources: []string{"request-uri", "to"},
		DomainSources: []string{"request-uri", "from", "to"},
	}
	if len(raw) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&options); err != nil {
			return nil, fmt.Errorf("invalid standard parser options: %w", err)
		}
		if _, err := decoder.Token(); err != io.EOF {
			return nil, fmt.Errorf("expected one standard parser options object")
		}
	}
	for _, sources := range [][]string{options.CallerSources, options.CalledSources, options.DomainSources} {
		if len(sources) > 8 {
			return nil, fmt.Errorf("parser options allow at most eight sources per field")
		}
		for i, source := range sources {
			if !validSource(source) {
				return nil, fmt.Errorf("invalid parser source %q", source)
			}
			sources[i] = strings.ToLower(source)
		}
	}
	return standard{options}, nil
}

func (s standard) Extract(request *sip.Request) (Claims, error) {
	claims := Claims{
		Caller: firstNumber(request, s.options.CallerSources),
		Called: firstNumber(request, s.options.CalledSources),
	}
	for _, source := range s.options.DomainSources {
		for _, value := range sourceValues(request, source) {
			host := sipHost(value)
			if host != "" && !slices.Contains(claims.Domains, host) {
				claims.Domains = append(claims.Domains, host)
			}
			if len(claims.Domains) == 8 {
				return claims, nil
			}
		}
	}
	return claims, nil
}

func validSource(source string) bool {
	if len(source) == 0 || len(source) > 64 {
		return false
	}
	for _, r := range source {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune("-.!%*_+`'~", r) {
			continue
		}
		return false
	}
	return true
}

type sourceValue struct {
	text string
	uri  *sip.Uri
}

func sourceValues(request *sip.Request, source string) []sourceValue {
	switch source {
	case "request-uri":
		return []sourceValue{{uri: &request.Recipient}}
	case "from", "f":
		return []sourceValue{{uri: &request.From().Address}}
	case "to", "t":
		return []sourceValue{{uri: &request.To().Address}}
	case "m":
		source = "contact"
	}
	var values []sourceValue
	for _, header := range request.GetHeaders(source) {
		for _, item := range splitAddresses(header.Value()) {
			item = strings.TrimSpace(item)
			value := sourceValue{text: item}
			var uri sip.Uri
			var params sip.HeaderParams
			if _, err := sip.ParseAddressValue(item, &uri, &params); err == nil {
				value.uri = &uri
			}
			values = append(values, value)
		}
	}
	return values
}

func splitAddresses(value string) []string {
	var values []string
	var quoted, angled, escaped bool
	start := 0
	for i, r := range value {
		if escaped {
			escaped = false
			continue
		}
		switch {
		case r == '\\' && quoted:
			escaped = true
		case r == '"':
			quoted = !quoted
		case !quoted && r == '<':
			angled = true
		case !quoted && r == '>':
			angled = false
		case !quoted && !angled && r == ',':
			values = append(values, value[start:i])
			start = i + 1
		}
	}
	return append(values, value[start:])
}

func firstNumber(request *sip.Request, sources []string) string {
	for _, source := range sources {
		for _, value := range sourceValues(request, source) {
			number := uriNumber(value.uri)
			if value.uri == nil {
				number = globalNumber(value.text)
			}
			if number != "" {
				return number
			}
		}
	}
	return ""
}

func uriNumber(uri *sip.Uri) string {
	if uri == nil {
		return ""
	}
	switch uri.Scheme {
	case "sip", "sips":
		return globalNumber(uri.User)
	case "tel":
		if uri.User == "" {
			return globalNumber(uri.Host)
		}
	}
	return ""
}

func globalNumber(value string) string {
	value, err := url.PathUnescape(value)
	if err != nil || !strings.HasPrefix(value, "+") {
		return ""
	}
	value = strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) {
			return -1
		}
		return r
	}, value)
	if !evaluation.ValidNumber(value) {
		return ""
	}
	return value
}

func sipHost(value sourceValue) string {
	if value.uri == nil || (value.uri.Scheme != "sip" && value.uri.Scheme != "sips") {
		return ""
	}
	host := value.uri.Host
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ""
	}
	domain, _ := evaluation.NormalizeDomain(host)
	return domain
}
