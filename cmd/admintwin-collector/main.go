// Command admintwin-collector — агент сбора AdminTwin (агентная модель §8.2, предварительная версия).
//
//	admintwin-collector enroll --server https://admintwin.example --token atw_enr_...   # одноразовая регистрация
//	admintwin-collector run                                                           # heartbeat и метрики узла
//
// Агент только сообщает о себе: имя узла, ОС, версию, адреса и базовые метрики (Linux: /proc, statfs).
// Он не принимает и не выполняет команд. Связь — исходящий HTTPS к ядру; учётка агента (выданная при
// регистрации) хранится в файле состояния с правами 0600. Подпись бинарника, mTLS, автообновление и
// офлайн-буфер (§8.2) в этой версии не реализованы.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0"

type state struct {
	Server      string `json:"server"`
	CollectorID string `json:"collector_id"`
	Secret      string `json:"collector_secret"`
	TenantID    string `json:"tenant_id"`
	AssetID     string `json:"asset_id"`
	Interval    int    `json:"heartbeat_interval_s"`
	CAFile      string `json:"ca_file,omitempty"`
}

func defaultState() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "AdminTwin", "collector.json")
	}
	if os.Geteuid() == 0 {
		return "/var/lib/admintwin-collector/state.json"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".admintwin-collector.json")
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		server := fs.String("server", "", "адрес AdminTwin (https://...)")
		token := fs.String("token", "", "одноразовый регистрационный токен")
		stateFile := fs.String("state", defaultState(), "файл состояния агента")
		caFile := fs.String("ca", "", "PEM CA сервера (если сертификат не из системного хранилища)")
		_ = fs.Parse(os.Args[2:])
		if *server == "" || *token == "" {
			fail("enroll: --server и --token обязательны")
		}
		if err := enroll(*server, *token, *stateFile, *caFile); err != nil {
			fail("enroll: " + err.Error())
		}
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		stateFile := fs.String("state", defaultState(), "файл состояния агента")
		once := fs.Bool("once", false, "один heartbeat и выход")
		_ = fs.Parse(os.Args[2:])
		if err := run(*stateFile, *once); err != nil {
			fail("run: " + err.Error())
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: admintwin-collector enroll --server URL --token TOKEN [--state FILE] [--ca FILE]\n       admintwin-collector run [--state FILE] [--once]")
	os.Exit(2)
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func client(caFile string) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file is not valid PEM")
		}
		tc.RootCAs = pool
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func post(cl *http.Client, url string, body any, hdr map[string]string, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "admintwin-collector/"+version)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var p struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &p)
		return fmt.Errorf("server returned %d: %s", resp.StatusCode, p.Detail)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func hostIPs() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
				out = append(out, ipn.IP.String())
			}
		}
	}
	return out
}

func enroll(server, token, stateFile, caFile string) error {
	server = strings.TrimRight(server, "/")
	if !strings.HasPrefix(server, "https://") && !strings.HasPrefix(server, "http://127.0.0.1") && !strings.HasPrefix(server, "http://localhost") {
		return errors.New("server must be https:// (plain http is allowed only for localhost)")
	}
	cl, err := client(caFile)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	var res state
	if err := post(cl, server+"/api/v1/collectors/register", map[string]any{"token": token, "hostname": host, "os": runtime.GOOS,
		"arch": runtime.GOARCH, "version": version, "ips": hostIPs()}, nil, &res); err != nil {
		return err
	}
	res.Server, res.CAFile = server, caFile
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	if err := os.WriteFile(stateFile, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("registered: collector %s, node %s (asset %s); state saved to %s\n", res.CollectorID, host, res.AssetID, stateFile)
	return nil
}

type sample struct {
	Metric string            `json:"metric"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
	At     time.Time         `json:"at"`
}

func run(stateFile string, once bool) error {
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		return fmt.Errorf("not enrolled (%w)", err)
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	cl, err := client(st.CAFile)
	if err != nil {
		return err
	}
	interval := time.Duration(st.Interval) * time.Second
	if interval < 10*time.Second {
		interval = 30 * time.Second
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hdr := map[string]string{"X-AdminTwin-Collector-ID": st.CollectorID, "X-AdminTwin-Collector-Secret": st.Secret}
	for {
		host, _ := os.Hostname()
		var out struct {
			Accepted int `json:"accepted"`
		}
		err := post(cl, st.Server+"/api/v1/collectors/heartbeat", map[string]any{"hostname": host, "version": version,
			"ips": hostIPs(), "samples": collect()}, hdr, &out)
		if err != nil {
			fmt.Fprintln(os.Stderr, time.Now().UTC().Format(time.RFC3339), "heartbeat failed:", err)
		} else {
			fmt.Println(time.Now().UTC().Format(time.RFC3339), "heartbeat ok, samples accepted:", out.Accepted)
		}
		if once {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}
