package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aitmaganbetov/admintwin/connectors/internal/common"
)

var errProbeDone = errors.New("host key captured")

// ScanHostKey возвращает ключ, который предъявляет SSH-сервер (authorized_keys-формат и отпечаток SHA256),
// без аутентификации. Ключ не закрепляется автоматически: администратор сверяет отпечаток и подтверждает
// его в мастере подключения (иначе подключение невозможно — ErrNoHostKey).
func ScanHostKey(ctx context.Context, address string, port int, timeout time.Duration) (authorized, fingerprint string, err error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	addr := common.HostPort(address, port, defaultSSHPort)
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tcp, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return "", "", fmt.Errorf("ssh: connect failed: %w", stripAddr(err))
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(timeout))
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User: "admintwin-hostkey-probe", Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errProbeDone
		},
	}
	_, _, _, herr := ssh.NewClientConn(tcp, addr, cfg)
	if got == nil {
		if herr == nil {
			herr = errors.New("no host key presented")
		}
		return "", "", fmt.Errorf("ssh: handshake failed: %v", herr)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got))), ssh.FingerprintSHA256(got), nil
}
