package connectors

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"time"

	"github.com/aitmaganbetov/admintwin/services/discovery"
)

// ScanTLSCertificate читает сертификат сервера без проверки цепочки и без отправки учётных данных:
// только TLS-рукопожатие, соединение сразу закрывается. Результат показывается администратору,
// который сверяет отпечаток и закрепляет его (inventory.Connection.TLSFingerprint).
func (s *Set) ScanTLSCertificate(ctx context.Context, address string, port int, serverName string) (*discovery.TLSCertificate, error) {
	if address == "" || port < 1 || port > 65535 {
		return nil, errors.New("tls scan: invalid address or port")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, InsecureSkipVerify: true}} //nolint:gosec // только чтение сертификата для подтверждения, данные не передаются
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("tls: server presented no certificate")
	}
	leaf := certs[0]
	sum := sha256.Sum256(leaf.Raw)
	out := &discovery.TLSCertificate{Fingerprint: discovery.FormatFingerprint(hex.EncodeToString(sum[:])), Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), DNSNames: leaf.DNSNames,
		SelfSigned: leaf.Subject.String() == leaf.Issuer.String()}
	now := time.Now()
	out.Expired = now.After(leaf.NotAfter) || now.Before(leaf.NotBefore)
	for _, ip := range leaf.IPAddresses {
		out.IPAddresses = append(out.IPAddresses, ip.String())
	}
	if len(out.DNSNames) > 20 {
		out.DNSNames = out.DNSNames[:20]
	}
	if len(out.IPAddresses) > 20 {
		out.IPAddresses = out.IPAddresses[:20]
	}
	return out, nil
}
