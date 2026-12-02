package discovery

import (
	"encoding/hex"
	"strings"
	"time"
)

// TLSCertificate — сертификат, который предъявил сервер (мастер подключения показывает его администратору).
type TLSCertificate struct {
	Fingerprint string    `json:"fingerprint"` // SHA-256 в виде "AA:BB:..."
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DNSNames    []string  `json:"dns_names,omitempty"`
	IPAddresses []string  `json:"ip_addresses,omitempty"`
	SelfSigned  bool      `json:"self_signed"`
	Expired     bool      `json:"expired"` // срок действия истёк или ещё не начался
}

// NormalizeFingerprint — SHA-256 отпечаток сертификата в каноническом виде (64 hex, нижний регистр,
// без разделителей). Принимает форматы Proxmox/OpenSSL ("AA:BB:..."), с пробелами или дефисами.
func NormalizeFingerprint(s string) (string, bool) {
	h := strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(s)))
	if strings.HasPrefix(h, "sha256") {
		h = strings.TrimPrefix(strings.TrimPrefix(h, "sha256"), "=")
	}
	if len(h) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", false
	}
	return h, true
}

// FormatFingerprint — отпечаток для показа: "AA:BB:..." (как в Proxmox и openssl x509 -fingerprint).
func FormatFingerprint(h string) string {
	h = strings.ToUpper(h)
	var b strings.Builder
	for i := 0; i+1 < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}
