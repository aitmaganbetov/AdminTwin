// Package linuxlab — эмулятор Linux-хоста за настоящим SSH-сервером для тестов и лабораторного стенда
// (cmd/admintwin-lab). Отвечает на команды из allowlist коннектора connectors/linux (hostname, os-release,
// systemctl list-units/show/restart, df, findmnt, journalctl, /proc/*), хранит состояние служб.
//
// Это не реальная ОС: вывод сформирован в формате GNU coreutils/systemd, которого ожидают разборщики
// коннектора. Проверка на реальных серверах фиксируется отдельно (docs/compatibility.md).
package linuxlab

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Unit — служба systemd эмулятора.
type Unit struct {
	Active   bool
	Restarts int
	Since    time.Time
}

// Host — состояние эмулируемого хоста.
type Host struct {
	Hostname  string
	OSRelease string // PRETTY_NAME
	// Users — логин → пароль (read-only учётка AdminTwin и учётка исполнения).
	Users map[string]string
	// Restricted — логины без прав на чтение системных файлов (проверка «недостаточно прав»).
	Restricted map[string]bool
	// Writers — логины, которым разрешён systemctl restart (учётка исполнения).
	Writers  map[string]bool
	DiskUsed int // процент заполнения корневой ФС
	Units    map[string]*Unit
	// Packages — установленные пакеты dpkg (apt-get install добавляет; пакет «missing-pkg» не существует).
	Packages map[string]bool
	// Upgradable — пакеты, которые apt-get upgrade обновит.
	Upgradable []string
	// Repos — известные Git-репозитории (https URL → имя файла Compose в корне; "" — файла нет).
	Repos map[string]string
	// Containers — контейнеры Docker: имя → запущен.
	Containers map[string]bool
	// Projects — развёрнутые проекты: каталог → URL репозитория; Compose — запущенные проекты.
	Projects map[string]string
	Compose  map[string]bool
}

// Server — SSH-сервер эмулятора.
type Server struct {
	mu      sync.Mutex
	host    Host
	signer  ssh.Signer
	ln      net.Listener
	started time.Time
	// Log — журнал выполненных команд (для тестов): "user: argv".
	Log []string
}

// New создаёт сервер с новым ключом хоста ed25519.
func New(h Host) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	if h.Units == nil {
		h.Units = map[string]*Unit{}
	}
	if h.Packages == nil {
		h.Packages = map[string]bool{}
	}
	if h.Containers == nil {
		h.Containers = map[string]bool{}
	}
	if h.Projects == nil {
		h.Projects = map[string]string{}
	}
	if h.Compose == nil {
		h.Compose = map[string]bool{}
	}
	if h.DiskUsed == 0 {
		h.DiskUsed = 41
	}
	now := time.Now()
	for _, u := range h.Units {
		if u.Since.IsZero() {
			u.Since = now.Add(-2 * time.Hour)
		}
	}
	return &Server{host: h, signer: signer, started: now.Add(-24 * time.Hour)}, nil
}

// HostKey — открытый ключ хоста в формате authorized_keys.
func (s *Server) HostKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.signer.PublicKey())))
}

// Fingerprint — отпечаток SHA256 ключа хоста.
func (s *Server) Fingerprint() string { return ssh.FingerprintSHA256(s.signer.PublicKey()) }

// Addr — адрес прослушивания.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// SetUnit меняет состояние службы (сценарий «служба упала»).
func (s *Server) SetUnit(name string, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.host.Units[name]
	if !ok {
		u = &Unit{}
		s.host.Units[name] = u
	}
	u.Active, u.Since = active, time.Now()
}

// UnitActive — состояние службы.
func (s *Server) UnitActive(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.host.Units[name]
	return ok && u.Active
}

// Listen начинает приём соединений на addr ("127.0.0.1:0").
func (s *Server) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			want, ok := s.host.Users[m.User()]
			s.mu.Unlock()
			if ok && want == string(p) {
				return &ssh.Permissions{Extensions: map[string]string{"user": m.User()}}, nil
			}
			return nil, errors.New("permission denied")
		},
	}
	cfg.AddHostKey(s.signer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	return nil
}

// Close останавливает сервер.
func (s *Server) Close() error {
	if s.ln == nil {
		return nil
	}
	return s.ln.Close()
}

func (s *Server) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	user := sc.Permissions.Extensions["user"]
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, in, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for r := range in {
				switch r.Type {
				case "env":
					_ = r.Reply(true, nil)
				case "exec":
					var p struct{ Cmd string }
					_ = ssh.Unmarshal(r.Payload, &p)
					_ = r.Reply(true, nil)
					out, errOut, code := s.exec(user, p.Cmd)
					_, _ = io.WriteString(ch, out)
					_, _ = io.WriteString(ch.Stderr(), errOut)
					st := make([]byte, 4)
					binary.BigEndian.PutUint32(st, uint32(code))
					_, _ = ch.SendRequest("exit-status", false, st)
					return
				default:
					_ = r.Reply(false, nil)
				}
			}
		}()
	}
}

// split — разбор командной строки коннектора (аргументы в одинарных кавычках POSIX).
func split(line string) []string {
	var out []string
	var b strings.Builder
	inQ, have := false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case inQ && ch == '\'':
			inQ = false
		case inQ:
			b.WriteByte(ch)
		case ch == '\'':
			inQ, have = true, true
		case ch == '\\' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
			have = true
		case ch == ' ':
			if have {
				out = append(out, b.String())
				b.Reset()
				have = false
			}
		default:
			b.WriteByte(ch)
			have = true
		}
	}
	if have {
		out = append(out, b.String())
	}
	return out
}

func (s *Server) exec(user, line string) (string, string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	argv := split(line)
	s.Log = append(s.Log, user+": "+strings.Join(argv, " "))
	if len(argv) == 0 {
		return "", "empty command", 127
	}
	if len(argv) > 3 && argv[0] == "sudo" {
		argv = argv[3:]
	}
	restricted := s.host.Restricted[user]
	writer := s.host.Writers[user]
	switch argv[0] {
	case "apt-get", "dpkg-query", "dpkg", "mkdir", "test", "git", "docker":
		return s.install(writer, argv)
	case "cat":
		if restricted {
			return "", "cat: " + argv[1] + ": Permission denied\n", 1
		}
		var b strings.Builder
		for _, f := range argv[1:] {
			b.WriteString(s.file(f))
		}
		return b.String(), "", 0
	case "systemctl":
		return s.systemctl(user, argv)
	case "df":
		return s.df(argv), "", 0
	case "findmnt":
		return "/ /dev/sda1 ext4\n/boot /dev/sda2 ext4\n/var/log /dev/sdb1 xfs\n", "", 0
	case "journalctl":
		if restricted {
			return "", "No journal files were opened due to insufficient permissions.\n", 1
		}
		unit := argv[2]
		u := s.host.Units[unit]
		ts := time.Now().UTC().Format("2006-01-02T15:04:05-0700")
		host := s.host.Hostname
		if u != nil && !u.Active {
			return fmt.Sprintf("%s %s systemd[1]: %s: Main process exited, code=exited, status=1/FAILURE\n%s %s systemd[1]: %s: Failed with result 'exit-code'.\n", ts, host, unit, ts, host, unit), "", 0
		}
		return fmt.Sprintf("%s %s systemd[1]: Started %s.\n", ts, host, unit), "", 0
	case "du":
		return "123456\t" + argv[len(argv)-1] + "\n", "", 0
	}
	return "", argv[0] + ": command not found\n", 127
}

func (s *Server) file(f string) string {
	switch f {
	case "/proc/sys/kernel/hostname":
		return s.host.Hostname + "\n"
	case "/etc/os-release":
		return fmt.Sprintf("PRETTY_NAME=%q\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n", s.host.OSRelease)
	case "/proc/uptime":
		return fmt.Sprintf("%.2f 1000.00\n", time.Since(s.started).Seconds())
	case "/proc/loadavg":
		return "0.21 0.18 0.12 1/301 4242\n"
	case "/proc/meminfo":
		return "MemTotal:        8000000 kB\nMemFree:         2000000 kB\nMemAvailable:    5200000 kB\n"
	case "/proc/stat":
		t := time.Since(s.started).Milliseconds() / 10
		return fmt.Sprintf("cpu  %d 0 %d %d 0 0 0 0 0 0\n", t/10, t/20, t)
	}
	return ""
}

func (s *Server) df(argv []string) string {
	if len(argv) == 3 && argv[2] == "-i" {
		return "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 3276800 300000 2976800 10% /\n/dev/sdb1 1000000 5000 995000 1% /var/log\n"
	}
	const size = int64(100_000_000_000)
	used := size * int64(s.host.DiskUsed) / 100
	root := fmt.Sprintf("/dev/sda1 %d %d %d %d%% /\n", size, used, size-used, s.host.DiskUsed)
	logs := "/dev/sdb1 50000000000 10000000000 40000000000 20% /var/log\n"
	head := "Filesystem 1-blocks Used Available Capacity Mounted on\n"
	if len(argv) == 4 {
		if strings.HasPrefix(argv[3], "/var/log") {
			return head + logs
		}
		return head + root
	}
	return head + root + "tmpfs 800000000 0 800000000 0% /run\n" + logs
}

func (s *Server) systemctl(user string, argv []string) (string, string, int) {
	if len(argv) >= 2 && argv[1] == "list-units" {
		names := make([]string, 0, len(s.host.Units))
		for n := range s.host.Units {
			names = append(names, n)
		}
		sort.Strings(names)
		var b strings.Builder
		for _, n := range names {
			st, sub := "active", "running"
			if !s.host.Units[n].Active {
				st, sub = "failed", "failed"
			}
			fmt.Fprintf(&b, "%s loaded %s %s %s\n", n, st, sub, strings.TrimSuffix(n, ".service"))
		}
		return b.String(), "", 0
	}
	if len(argv) == 4 && argv[1] == "enable" && argv[2] == "--now" {
		if !s.host.Writers[user] {
			return "", "Failed to enable unit: Access denied\n", 4
		}
		if argv[3] == "docker.service" && !s.host.Packages["docker.io"] {
			return "", "Failed to enable unit: Unit file docker.service does not exist.\n", 1
		}
		s.host.Units[argv[3]] = &Unit{Active: true, Since: time.Now()}
		return "Created symlink /etc/systemd/system/multi-user.target.wants/" + argv[3] + ".\n", "", 0
	}
	if len(argv) == 3 && argv[1] == "restart" {
		if !s.host.Writers[user] {
			return "", "Failed to restart " + argv[2] + ": Access denied\n", 4
		}
		u, ok := s.host.Units[argv[2]]
		if !ok {
			return "", "Failed to restart " + argv[2] + ": Unit " + argv[2] + " not found.\n", 5
		}
		u.Active, u.Restarts, u.Since = true, u.Restarts+1, time.Now()
		return "", "", 0
	}
	if len(argv) >= 5 && argv[1] == "show" {
		props := strings.Split(strings.TrimPrefix(argv[len(argv)-2], "--property="), ",")
		var b strings.Builder
		for i, n := range argv[2 : len(argv)-2] {
			if i > 0 {
				b.WriteString("\n")
			}
			u := s.host.Units[n]
			for _, p := range props {
				fmt.Fprintf(&b, "%s=%s\n", p, s.prop(n, u, p))
			}
		}
		return b.String(), "", 0
	}
	return "", "unsupported systemctl call\n", 1
}

func (s *Server) prop(name string, u *Unit, p string) string {
	if u == nil {
		switch p {
		case "Id":
			return name
		case "LoadState":
			return "not-found"
		case "ActiveState":
			return "inactive"
		case "SubState":
			return "dead"
		}
		return ""
	}
	active, sub := "active", "running"
	if !u.Active {
		active, sub = "failed", "failed"
	}
	switch p {
	case "Id":
		return name
	case "LoadState":
		return "loaded"
	case "ActiveState":
		return active
	case "SubState":
		return sub
	case "MainPID":
		if u.Active {
			return "1234"
		}
		return "0"
	case "NRestarts":
		return fmt.Sprint(u.Restarts)
	case "ActiveEnterTimestamp":
		return u.Since.UTC().Format("Mon 2006-01-02 15:04:05 MST")
	case "ActiveEnterTimestampMonotonic":
		return fmt.Sprint(u.Since.Sub(s.started).Microseconds())
	}
	return ""
}

// install — apt/dpkg, git и docker для runbook установки и развёртывания (вызывается под s.mu).
func (s *Server) install(writer bool, argv []string) (string, string, int) {
	h := &s.host
	denied := func() (string, string, int) {
		return "", argv[0] + ": Permission denied (are you root?)\n", 100
	}
	switch argv[0] {
	case "apt-get":
		simulate := len(argv) > 1 && argv[1] == "-s"
		if !simulate && !writer {
			return "", "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n", 100
		}
		switch argv[len(argv)-1] {
		case "update":
			return "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nReading package lists... Done\n", "", 0
		case "upgrade":
			var b strings.Builder
			for _, p := range h.Upgradable {
				if simulate {
					fmt.Fprintf(&b, "Inst %s [1.0] (1.1 Ubuntu:24.04/noble-updates [amd64])\n", p)
				} else {
					fmt.Fprintf(&b, "Setting up %s (1.1) ...\n", p)
				}
			}
			if !simulate {
				h.Upgradable = nil
			}
			return b.String(), "", 0
		}
		i := slices.Index(argv, "--no-install-recommends")
		if i < 0 {
			return "", "E: Invalid operation\n", 100
		}
		var b strings.Builder
		for _, p := range argv[i+1:] {
			if p == "missing-pkg" {
				return "", "E: Unable to locate package " + p + "\n", 100
			}
			if simulate {
				fmt.Fprintf(&b, "Inst %s (1.0 Ubuntu:24.04/noble [amd64])\n", p)
				continue
			}
			h.Packages[p] = true
			fmt.Fprintf(&b, "Setting up %s (1.0) ...\n", p)
		}
		return b.String(), "", 0
	case "dpkg-query":
		p := argv[len(argv)-1]
		if !h.Packages[p] {
			return "", "dpkg-query: no packages found matching " + p + "\n", 1
		}
		return "install ok installed", "", 0
	case "dpkg":
		return "", "", 0
	case "mkdir":
		if !writer {
			return denied()
		}
		return "", "", 0
	case "test":
		if len(argv) != 3 {
			return "", "", 2
		}
		dir := strings.TrimSuffix(argv[2], "/.git")
		if argv[1] == "-d" {
			if _, ok := h.Projects[dir]; ok {
				return "", "", 0
			}
			return "", "", 1
		}
		d, f := path.Split(argv[2])
		if url, ok := h.Projects[path.Clean(d)]; ok && h.Repos[url] == f && f != "" {
			return "", "", 0
		}
		return "", "", 1
	case "git":
		if !h.Packages["git"] {
			return "", "git: command not found\n", 127
		}
		if len(argv) > 2 && argv[1] == "clone" {
			url, dir := argv[len(argv)-2], argv[len(argv)-1]
			if !writer {
				return "", "fatal: could not create work tree dir '" + dir + "': Permission denied\n", 128
			}
			if _, ok := h.Repos[url]; !ok {
				return "", "fatal: repository '" + url + "' not found\n", 128
			}
			h.Projects[dir] = url
			return "", "Cloning into '" + dir + "'...\n", 0
		}
		dir := argv[2]
		url, ok := h.Projects[dir]
		if !ok {
			return "", "fatal: cannot change to '" + dir + "': No such file or directory\n", 128
		}
		if slices.Contains(argv, "get-url") {
			return url + "\n", "", 0
		}
		return "", "", 0
	case "docker":
		if u := h.Units["docker.service"]; u == nil || !u.Active {
			return "", "docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n", 1
		}
		if !writer {
			return "", "permission denied while trying to connect to the Docker daemon socket\n", 1
		}
		switch {
		case argv[1] == "run":
			name := argv[slices.Index(argv, "--name")+1]
			if _, ok := h.Containers[name]; ok {
				return "", "docker: Error response from daemon: Conflict. The container name \"/" + name + "\" is already in use.\n", 125
			}
			h.Containers[name] = true
			return "4f1c2b3a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a\n", "", 0
		case argv[1] == "inspect":
			running, ok := h.Containers[argv[len(argv)-1]]
			if !ok {
				return "", "Error: No such object: " + argv[len(argv)-1] + "\n", 1
			}
			return fmt.Sprintf("%v\n", running), "", 0
		case argv[1] == "compose" && slices.Contains(argv, "up"):
			h.Compose[argv[slices.Index(argv, "-p")+1]] = true
			return "", " Container web-1  Started\n", 0
		case argv[1] == "compose" && slices.Contains(argv, "ps"):
			if h.Compose[argv[3]] {
				return "7d6e5f4a3b2c\n", "", 0
			}
			return "", "", 0
		}
		return "", "docker: unsupported call\n", 1
	}
	return "", argv[0] + ": command not found\n", 127
}
