package lists

import (
	"errors"
	"net/netip"
	"strings"
	"unicode"
)

var numberSeparators = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "")

// NormalizeNumber rewrites the common spellings of one phone number to the
// same international form, so that 0987654321, 84987654321, 0084987654321
// and +84 987 654 321 compare equal. Anything that isn't recognizably a
// national or international number, such as the extension 1099 or
// "anonymous", is returned as-is. National forms are only rewritten when
// countryCode (digits, such as "84") is configured.
func NormalizeNumber(raw, countryCode string) string {
	raw = strings.TrimSpace(raw)
	compact := numberSeparators.Replace(raw)
	digits, international := strings.CutPrefix(compact, "+")
	if !allDigits(digits) {
		return raw
	}
	if international {
		return compact
	}
	if rest, ok := strings.CutPrefix(digits, "00"); ok && len(rest) >= 8 && rest[0] != '0' {
		return "+" + rest
	}
	if countryCode == "" {
		return compact
	}
	// National numbers are a trunk 0 plus 9 or 10 digits.
	if (len(digits) == 10 || len(digits) == 11) && digits[0] == '0' && digits[1] != '0' {
		return "+" + countryCode + digits[1:]
	}
	if rest, ok := strings.CutPrefix(digits, countryCode); ok && (len(rest) == 9 || len(rest) == 10) && rest[0] != '0' {
		return "+" + digits
	}
	return compact
}

// ValidCountryCode reports whether code can be a default_country_code:
// 1 to 3 digits without a leading zero, such as 84.
func ValidCountryCode(code string) bool {
	return allDigits(code) && len(code) <= 3 && code[0] != '0'
}

func allDigits(value string) bool {
	return value != "" && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) == -1
}

// listableNumber validates a number someone wants to block or allow. An IP
// address is rejected explicitly: it is the typical symptom of an import file
// with its type column mixed up.
func listableNumber(raw, countryCode string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("number is required")
	}
	_, addressErr := netip.ParseAddr(raw)
	_, prefixErr := netip.ParsePrefix(raw)
	if addressErr == nil || prefixErr == nil {
		return "", errors.New("this is an IP address or network, not a number")
	}
	number := NormalizeNumber(raw, countryCode)
	if len(number) > 64 || strings.ContainsFunc(number, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", errors.New("number must be at most 64 bytes without spaces")
	}
	return number, nil
}
