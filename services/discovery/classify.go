package discovery

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// ConnError — ошибка коннектора с явным классом (коннекторы могут возвращать её сами).
type ConnError struct {
	Class string // inventory.Conn*
	Err   error
}

func (e *ConnError) Error() string { return e.Err.Error() }
func (e *ConnError) Unwrap() error { return e.Err }

// Classify относит ошибку проверки связи к классу: сеть, аутентификация, права, ключ хоста, TLS.
// Тексты ошибок коннекторов не содержат секретов (контракт connectors/*); здесь они не расширяются.
func Classify(err error) string {
	if err == nil {
		return inventory.ConnOK
	}
	var ce *ConnError
	if errors.As(err, &ce) && ce.Class != "" {
		return ce.Class
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return inventory.ConnNetwork
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return inventory.ConnNetwork
	}
	m := strings.ToLower(err.Error())
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(m, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("host key mismatch", "host_key is not configured", "expected host key"):
		return inventory.ConnHostKey
	case has("x509", "certificate", "tls negotiation", "tls handshake", "tls:"):
		return inventory.ConnTLS
	case has("authentication failed", "unable to authenticate", "unauthorized", "status 401",
		"credential unavailable", "no usable credential", "credential has no username",
		"api token is not configured", "invalid token", "authentication failure"):
		return inventory.ConnAuth
	case has("permission denied", "permission check failed", "insufficient privilege", "status 403",
		"forbidden", "access denied", "exited with code", "no privileges"):
		return inventory.ConnPermission
	case has("connect failed", "connection refused", "connection failed", "no route", "unreachable",
		"no such host", "i/o timeout", "timeout", "request failed", "handshake failed", "connection reset", "eof"):
		return inventory.ConnNetwork
	}
	return inventory.ConnError
}

// ClassHint — пояснение для администратора: что проверить при данном классе ошибки.
func ClassHint(class string) string {
	switch class {
	case inventory.ConnNetwork:
		return "Нет сетевого доступа: проверьте адрес, порт, маршрут и межсетевой экран между AdminTwin и объектом."
	case inventory.ConnAuth:
		return "Объект отклонил учётные данные (или они не найдены в хранилище секретов): проверьте логин, пароль/ключ/токен профиля доступа."
	case inventory.ConnPermission:
		return "Подключение и вход выполнены, но у учётной записи недостаточно прав на чтение: выдайте read-only права, указанные в инструкции коннектора."
	case inventory.ConnHostKey:
		return "Ключ хоста не подтверждён или изменился: сверьте отпечаток с консолью сервера и подтвердите его."
	case inventory.ConnTLS:
		return "Сертификат объекта не прошёл проверку: подтвердите его по отпечатку SHA-256, укажите CA-сертификат в профиле доступа или имя сервера TLS."
	}
	return "Коннектор вернул ошибку: подробности — в поле detail."
}
