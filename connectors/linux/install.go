package linux

// Установка ПО и развёртывание (runbook linux.package.install, linux.packages.upgrade, linux.docker.install,
// docker.container.run, app.project.deploy). Как и остальные write-операции коннектора, команды строятся только
// конструкторами этого файла из проверенных параметров, а перед исполнением argv повторно сверяется с шаблонами
// (installTemplate). Произвольного shell нет: каждый шаг — отдельная команда SSH exec с экранированием аргументов.
//
// Каждое действие исполняется только Execution Gateway после согласования ChangeRequest (§11): агенты ИИ
// лишь предлагают runbook через change.propose.

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aitmaganbetov/admintwin/connectors/internal/common"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// Действия builtin-движка для установки и развёртывания.
const (
	ActionAptInstall    = "apt_install"
	ActionAptUpgrade    = "apt_upgrade"
	ActionDockerInstall = "docker_install"
	ActionDockerRun     = "docker_run"
	ActionProjectDeploy = "project_deploy"
)

// InstallActions — действия, которые обслуживает InstallEngine.
var InstallActions = []string{ActionAptInstall, ActionAptUpgrade, ActionDockerInstall, ActionDockerRun, ActionProjectDeploy}

// DefaultInstallPackages — allowlist пакетов (совпадает с enum runbook linux.package.install).
var DefaultInstallPackages = []string{"nginx", "git", "curl", "wget", "htop", "unzip", "certbot", "python3-certbot-nginx",
	"fail2ban", "ufw", "rsync", "jq"}

// dockerPackages — пакеты Docker Engine и плагина compose из репозитория дистрибутива (Ubuntu/Debian).
var dockerPackages = []string{"docker.io", "docker-compose-v2"}

// ProjectsRoot — каталог проектов, развёрнутых AdminTwin (каждый проект — подкаталог с именем проекта).
const ProjectsRoot = "/opt/admintwin/projects"

// composeFiles — имена файлов Compose в порядке, в котором их ищет docker compose.
var composeFiles = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

var (
	pkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,99}$`)
	// образ: [registry[:port]/]path[:tag][@sha256:digest]; без ведущего «-» (не может стать опцией)
	imageRe      = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$`)
	ctrNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	portsRe      = regexp.MustCompile(`^([0-9]{1,5}):([0-9]{1,5})$`)
	projectRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	branchRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)
	repoURLRe    = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)+/?$`)
	dpkgStatusRe = regexp.MustCompile(`^-f=\$\{Status\}$`)
)

const (
	dpkgOptDef = "Dpkg::Options::=--force-confdef"
	dpkgOptOld = "Dpkg::Options::=--force-confold"
	// maxStepLog — сколько последних байт вывода каждого шага попадает в отчёт исполнения.
	maxStepLog = 6 << 10
)

// --- проверка параметров ---

func (c *Connector) packageAllowed(p string) bool {
	return pkgNameRe.MatchString(p) && slices.Contains(c.o.InstallPackages, p)
}

// ValidImage — ссылка на образ контейнера (без ведущего «-», не длиннее 255).
func ValidImage(s string) bool { return len(s) <= 255 && imageRe.MatchString(s) }

// ValidContainerName — имя контейнера Docker.
func ValidContainerName(s string) bool { return ctrNameRe.MatchString(s) }

// ValidPorts — одна публикация порта host:container, оба в 1..65535.
func ValidPorts(s string) bool {
	m := portsRe.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	for _, p := range m[1:] {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return false
		}
	}
	return true
}

// ValidProjectName — имя проекта Compose (и подкаталога в ProjectsRoot).
func ValidProjectName(s string) bool { return projectRe.MatchString(s) }

// ValidBranch — имя ветки/тега Git без «..», «//», «@{», завершающих «/» и «.lock».
func ValidBranch(s string) bool {
	return branchRe.MatchString(s) && !strings.Contains(s, "..") && !strings.Contains(s, "//") &&
		!strings.Contains(s, "@{") && !strings.HasSuffix(s, "/") && !strings.HasSuffix(s, ".lock") && !strings.HasSuffix(s, ".")
}

// ValidRepoURL — https-адрес Git-репозитория без учётных данных, query и fragment.
func ValidRepoURL(s string) bool {
	if len(s) > 300 || !repoURLRe.MatchString(s) {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(s, "https://"), "/")[1:] {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func projectDir(name string) string { return path.Join(ProjectsRoot, name) }

func validProjectPath(p string) bool {
	dir, name := path.Split(p)
	return path.Clean(dir) == ProjectsRoot && ValidProjectName(name)
}

func validComposePath(p string) bool {
	dir, file := path.Split(p)
	return validProjectPath(path.Clean(dir)) && slices.Contains(composeFiles, file)
}

// --- конструкторы команд ---

func cmdAptUpdate() command { return command{argv: []string{"apt-get", "-q", "update"}, write: true} }

func (c *Connector) cmdAptInstall(pkgs []string, simulate bool) (command, error) {
	if len(pkgs) == 0 || len(pkgs) > 8 {
		return command{}, ErrNotAllowlisted
	}
	for _, p := range pkgs {
		if !c.packageAllowed(p) && !slices.Contains(dockerPackages, p) {
			return command{}, ErrNotAllowlisted
		}
	}
	if simulate {
		return command{argv: append([]string{"apt-get", "-s", "-q", "install", "--no-install-recommends"}, pkgs...)}, nil
	}
	argv := []string{"apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "install", "--no-install-recommends"}
	return command{argv: append(argv, pkgs...), write: true}, nil
}

func cmdAptUpgrade(simulate bool) command {
	if simulate {
		return command{argv: []string{"apt-get", "-s", "-q", "upgrade"}}
	}
	return command{argv: []string{"apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "upgrade"}, write: true}
}

func cmdDpkgStatus(pkg string) (command, error) {
	if !pkgNameRe.MatchString(pkg) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"dpkg-query", "-W", "-f=${Status}", pkg}}, nil
}

func cmdDpkgAudit() command { return command{argv: []string{"dpkg", "--audit"}} }

func cmdEnableDocker() command {
	return command{argv: []string{"systemctl", "enable", "--now", "docker.service"}, write: true}
}

func cmdDockerRun(name, image, ports string) (command, error) {
	if !ValidContainerName(name) || !ValidImage(image) || (ports != "" && !ValidPorts(ports)) {
		return command{}, ErrNotAllowlisted
	}
	argv := []string{"docker", "run", "-d", "--name", name, "--restart", "unless-stopped"}
	if ports != "" {
		argv = append(argv, "-p", ports)
	}
	return command{argv: append(argv, image), write: true}, nil
}

// cmdDockerRunning — состояние контейнера (через sudo, как и запуск: сокет Docker доступен root/группе docker).
func cmdDockerRunning(name string) (command, error) {
	if !ValidContainerName(name) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"docker", "inspect", "-f", "{{.State.Running}}", name}, write: true}, nil
}

func cmdComposeRunning(project string) (command, error) {
	if !ValidProjectName(project) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"docker", "compose", "-p", project, "ps", "--status", "running", "-q"}, write: true}, nil
}

func cmdMkdirProjects() command {
	return command{argv: []string{"mkdir", "-p", ProjectsRoot}, write: true}
}

func cmdTestGit(dir string) (command, error) {
	if !validProjectPath(dir) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"test", "-d", dir + "/.git"}, write: true}, nil
}

func cmdTestFile(file string) (command, error) {
	if !validComposePath(file) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"test", "-f", file}, write: true}, nil
}

func cmdGitClone(url, branch, dir string) (command, error) {
	if !ValidRepoURL(url) || !ValidBranch(branch) || !validProjectPath(dir) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"git", "clone", "--depth", "1", "--branch", branch, "--", url, dir}, write: true}, nil
}

func cmdGitRemote(dir string) (command, error) {
	if !validProjectPath(dir) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"git", "-C", dir, "remote", "get-url", "origin"}, write: true}, nil
}

func cmdGitFetch(dir, branch string) (command, error) {
	if !validProjectPath(dir) || !ValidBranch(branch) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"git", "-C", dir, "fetch", "--depth", "1", "origin", branch}, write: true}, nil
}

func cmdGitReset(dir string) (command, error) {
	if !validProjectPath(dir) {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"git", "-C", dir, "reset", "--hard", "FETCH_HEAD"}, write: true}, nil
}

func cmdComposeUp(file, project string) (command, error) {
	if !validComposePath(file) || !ValidProjectName(project) || path.Base(path.Dir(file)) != project {
		return command{}, ErrNotAllowlisted
	}
	return command{argv: []string{"docker", "compose", "-f", file, "-p", project, "up", "-d", "--build", "--remove-orphans"}, write: true}, nil
}

// installTemplate — повторная сверка argv команд установки/развёртывания с шаблонами (allowed).
func (c *Connector) installTemplate(a []string) bool {
	if len(a) == 0 {
		return false
	}
	switch a[0] {
	case "apt-get":
		if eq(a, "apt-get", "-q", "update") || eq(a, "apt-get", "-s", "-q", "upgrade") ||
			eq(a, "apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "upgrade") {
			return true
		}
		var pkgs []string
		switch {
		case len(a) > 5 && eq(a[:5], "apt-get", "-s", "-q", "install", "--no-install-recommends"):
			pkgs = a[5:]
		case len(a) > 9 && eq(a[:9], "apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "install", "--no-install-recommends"):
			pkgs = a[9:]
		default:
			return false
		}
		if len(pkgs) > 8 {
			return false
		}
		for _, p := range pkgs {
			if !c.packageAllowed(p) && !slices.Contains(dockerPackages, p) {
				return false
			}
		}
		return true
	case "dpkg-query":
		return len(a) == 4 && a[1] == "-W" && dpkgStatusRe.MatchString(a[2]) && pkgNameRe.MatchString(a[3])
	case "dpkg":
		return eq(a, "dpkg", "--audit")
	case "systemctl":
		return eq(a, "systemctl", "enable", "--now", "docker.service")
	case "mkdir":
		return eq(a, "mkdir", "-p", ProjectsRoot)
	case "test":
		if len(a) != 3 {
			return false
		}
		switch a[1] {
		case "-d":
			return strings.HasSuffix(a[2], "/.git") && validProjectPath(strings.TrimSuffix(a[2], "/.git"))
		case "-f":
			return validComposePath(a[2])
		}
		return false
	case "git":
		switch {
		case len(a) == 9 && eq(a[:5], "git", "clone", "--depth", "1", "--branch") && a[6] == "--":
			return ValidBranch(a[5]) && ValidRepoURL(a[7]) && validProjectPath(a[8])
		case len(a) == 6 && a[1] == "-C" && eq(a[3:], "remote", "get-url", "origin"):
			return validProjectPath(a[2])
		case len(a) == 8 && a[1] == "-C" && eq(a[3:7], "fetch", "--depth", "1", "origin"):
			return validProjectPath(a[2]) && ValidBranch(a[7])
		case len(a) == 6 && a[1] == "-C" && eq(a[3:], "reset", "--hard", "FETCH_HEAD"):
			return validProjectPath(a[2])
		}
		return false
	case "docker":
		switch {
		case len(a) >= 8 && eq(a[:4], "docker", "run", "-d", "--name") && eq(a[5:7], "--restart", "unless-stopped"):
			rest := a[7:]
			if len(rest) == 3 && rest[0] == "-p" && ValidPorts(rest[1]) {
				rest = rest[2:]
			}
			return len(rest) == 1 && ValidContainerName(a[4]) && ValidImage(rest[0])
		case len(a) == 5 && eq(a[:4], "docker", "inspect", "-f", "{{.State.Running}}"):
			return ValidContainerName(a[4])
		case len(a) == 8 && eq(a[:3], "docker", "compose", "-p") && eq(a[4:], "ps", "--status", "running", "-q"):
			return ValidProjectName(a[3])
		case len(a) == 10 && eq(a[:3], "docker", "compose", "-f") && a[4] == "-p" && eq(a[6:], "up", "-d", "--build", "--remove-orphans"):
			return validComposePath(a[3]) && ValidProjectName(a[5]) && path.Base(path.Dir(a[3])) == a[5]
		}
		return false
	}
	return false
}

// --- исполнение ---

// InstallEngine — действия установки и развёртывания (builtin поверх SSH).
func (c *Connector) InstallEngine() gateway.Engine { return installEngine{c} }

type installEngine struct{ c *Connector }

// stepLog — журнал шагов исполнения: команда, код возврата и хвост вывода (без секретов: учётные данные
// в argv не передаются, адрес репозитория не содержит userinfo по ValidRepoURL).
type stepLog struct{ b strings.Builder }

func (l *stepLog) add(argv []string, exit int, out, errOut string) {
	fmt.Fprintf(&l.b, "$ %s  → exit %d\n", strings.Join(argv, " "), exit)
	if t := tail(strings.TrimSpace(out), maxStepLog); t != "" {
		l.b.WriteString(t + "\n")
	}
	if t := tail(strings.TrimSpace(errOut), maxStepLog/2); t != "" {
		l.b.WriteString("stderr: " + t + "\n")
	}
}

func (l *stepLog) note(s string) { l.b.WriteString(s + "\n") }

func (l *stepLog) String() string { return common.Truncate(l.b.String(), 60<<10) }

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// tailWriter хранит только последние max байт вывода (журналы apt могут быть длинными).
type tailWriter struct {
	b   []byte
	max int
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2*t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailWriter) String() string { return tail(string(t.b), t.max) }

// errStep — шаг завершился ненулевым кодом: дальнейшие шаги не выполняются.
type errStep struct {
	argv []string
	exit int
}

func (e errStep) Error() string { return fmt.Sprintf("%s exited with code %d", e.argv[0], e.exit) }

// runner выполняет шаги в одной SSH-сессии и ведёт журнал.
type runner struct {
	s   *session
	log *stepLog
}

// step — команда, которая должна завершиться с кодом 0.
func (r runner) step(ctx context.Context, cmd command) (string, error) {
	out, res, err := r.try(ctx, cmd)
	if err != nil {
		return out, err
	}
	if res.exit != 0 {
		return out, errStep{argv: cmd.argv, exit: res.exit}
	}
	return out, nil
}

// try — команда, ненулевой код которой не ошибка (проверки test -d / test -f).
func (r runner) try(ctx context.Context, cmd command) (string, execResult, error) {
	w := &tailWriter{max: maxStepLog}
	res, err := r.s.run(ctx, cmd, w)
	r.log.add(cmd.argv, res.exit, w.String(), res.stderr)
	return w.String(), res, err
}

func (e installEngine) Execute(ctx context.Context, req gateway.EngineRequest) (gateway.EngineResult, error) {
	c := e.c
	if !slices.Contains(InstallActions, req.Action) {
		return gateway.EngineResult{}, fmt.Errorf("builtin: unsupported action %q", req.Action)
	}
	str := func(k string) string { v, _ := req.Params[k].(string); return v }
	// Параметры проверены по схеме runbook (ValidateParams); здесь — повторная проверка (defense in depth).
	switch req.Action {
	case ActionAptInstall:
		if !c.packageAllowed(str("package")) {
			return gateway.EngineResult{}, errors.New("builtin: package is not in the install allowlist")
		}
	case ActionDockerRun:
		if !ValidContainerName(str("name")) || !ValidImage(str("image")) || (str("ports") != "" && !ValidPorts(str("ports"))) {
			return gateway.EngineResult{}, errors.New("builtin: invalid container parameters")
		}
	case ActionProjectDeploy:
		if !ValidRepoURL(str("repo_url")) || !ValidBranch(str("branch")) || !ValidProjectName(str("name")) {
			return gateway.EngineResult{}, errors.New("builtin: invalid project parameters")
		}
	}
	if req.DryRun && req.Action != ActionAptInstall && req.Action != ActionAptUpgrade {
		return gateway.EngineResult{}, fmt.Errorf("builtin: %s does not support dry run", req.Action)
	}
	if err := common.CheckLease(req.Lease, c.o.Now()); err != nil {
		return gateway.EngineResult{}, err
	}
	s, err := c.dial(ctx, req.Asset.Connection, req.Lease.Credential)
	if err != nil {
		if ctx.Err() != nil {
			return gateway.EngineResult{}, gateway.ErrCancelConfirmed
		}
		return gateway.EngineResult{}, err
	}
	defer s.close()
	log := &stepLog{}
	r := runner{s: s, log: log}

	switch req.Action {
	case ActionAptInstall:
		err = c.aptInstall(ctx, r, []string{str("package")}, req.DryRun)
	case ActionAptUpgrade:
		err = c.aptUpgrade(ctx, r, req.DryRun)
	case ActionDockerInstall:
		err = c.dockerInstall(ctx, r)
	case ActionDockerRun:
		var cmd command
		if cmd, err = cmdDockerRun(str("name"), str("image"), str("ports")); err == nil {
			_, err = r.step(ctx, cmd)
		}
	case ActionProjectDeploy:
		err = c.projectDeploy(ctx, r, str("repo_url"), str("branch"), str("name"))
	}
	var se errStep
	if errors.As(err, &se) {
		// Команда выполнена и завершилась ошибкой: это результат исполнения, а не сбой канала.
		return gateway.EngineResult{Stdout: log.String(), Stderr: se.Error(), ExitCode: se.exit}, nil
	}
	if err != nil {
		return gateway.EngineResult{Stdout: log.String()}, err
	}
	return gateway.EngineResult{Stdout: log.String()}, nil
}

func (c *Connector) aptInstall(ctx context.Context, r runner, pkgs []string, dry bool) error {
	if dry {
		cmd, err := c.cmdAptInstall(pkgs, true)
		if err != nil {
			return err
		}
		_, err = r.step(ctx, cmd)
		return err
	}
	if _, err := r.step(ctx, cmdAptUpdate()); err != nil {
		return err
	}
	cmd, err := c.cmdAptInstall(pkgs, false)
	if err != nil {
		return err
	}
	_, err = r.step(ctx, cmd)
	return err
}

func (c *Connector) aptUpgrade(ctx context.Context, r runner, dry bool) error {
	if !dry {
		if _, err := r.step(ctx, cmdAptUpdate()); err != nil {
			return err
		}
	}
	out, err := r.step(ctx, cmdAptUpgrade(dry))
	if err == nil && dry {
		n := 0
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, "Inst ") {
				n++
			}
		}
		r.log.note(fmt.Sprintf("dry-run: %d package(s) would be upgraded (package lists as of the last apt-get update)", n))
	}
	return err
}

func (c *Connector) dockerInstall(ctx context.Context, r runner) error {
	if err := c.aptInstall(ctx, r, dockerPackages, false); err != nil {
		return err
	}
	_, err := r.step(ctx, cmdEnableDocker())
	return err
}

// projectDeploy — git clone (или fetch + reset существующего клона того же репозитория) в
// ProjectsRoot/<name> и docker compose up -d --build.
func (c *Connector) projectDeploy(ctx context.Context, r runner, url, branch, name string) error {
	dir := projectDir(name)
	if _, err := r.step(ctx, cmdMkdirProjects()); err != nil {
		return err
	}
	test, err := cmdTestGit(dir)
	if err != nil {
		return err
	}
	_, res, err := r.try(ctx, test)
	if err != nil {
		return err
	}
	if res.exit == 0 {
		// Проект уже развёрнут: обновляем, только если это клон того же репозитория.
		remote, err := cmdGitRemote(dir)
		if err != nil {
			return err
		}
		out, err := r.step(ctx, remote)
		if err != nil {
			return err
		}
		if got := strings.TrimSpace(out); strings.TrimSuffix(got, "/") != strings.TrimSuffix(url, "/") {
			r.log.note("project " + name + " already exists and was cloned from another repository; choose another name")
			return errStep{argv: []string{"git", "remote"}, exit: 1}
		}
		fetch, err := cmdGitFetch(dir, branch)
		if err != nil {
			return err
		}
		if _, err := r.step(ctx, fetch); err != nil {
			return err
		}
		reset, err := cmdGitReset(dir)
		if err != nil {
			return err
		}
		if _, err := r.step(ctx, reset); err != nil {
			return err
		}
	} else {
		clone, err := cmdGitClone(url, branch, dir)
		if err != nil {
			return err
		}
		if _, err := r.step(ctx, clone); err != nil {
			return err
		}
	}
	for _, f := range composeFiles {
		cmd, err := cmdTestFile(path.Join(dir, f))
		if err != nil {
			return err
		}
		_, res, err := r.try(ctx, cmd)
		if err != nil {
			return err
		}
		if res.exit != 0 {
			continue
		}
		up, err := cmdComposeUp(path.Join(dir, f), name)
		if err != nil {
			return err
		}
		_, err = r.step(ctx, up)
		return err
	}
	r.log.note("no compose file (" + strings.Join(composeFiles, ", ") + ") in the repository root")
	return errStep{argv: []string{"docker", "compose"}, exit: 1}
}

// --- факты для post_check ---

// PackageInstalled — пакет в состоянии «install ok installed».
func (c *Connector) PackageInstalled(ctx context.Context, a inventory.Asset, cred gateway.Credential, pkg string) (bool, error) {
	cmd, err := cmdDpkgStatus(pkg)
	if err != nil {
		return false, err
	}
	var ok bool
	err = c.withSession(ctx, a, cred, func(ctx context.Context, s *session) error {
		out, res, err := s.output(ctx, cmd, 4<<10)
		if err != nil {
			return err
		}
		ok = res.exit == 0 && strings.TrimSpace(out) == "install ok installed"
		return nil
	})
	return ok, err
}

// PackagesConsistent — dpkg --audit не сообщает о незавершённых или сломанных пакетах.
func (c *Connector) PackagesConsistent(ctx context.Context, a inventory.Asset, cred gateway.Credential) (bool, error) {
	var ok bool
	err := c.withSession(ctx, a, cred, func(ctx context.Context, s *session) error {
		out, res, err := s.output(ctx, cmdDpkgAudit(), 64<<10)
		if err != nil {
			return err
		}
		ok = res.exit == 0 && strings.TrimSpace(out) == ""
		return nil
	})
	return ok, err
}

// DockerContainerRunning — контейнер с именем name запущен (docker inspect по SSH).
func (c *Connector) DockerContainerRunning(ctx context.Context, a inventory.Asset, cred gateway.Credential, name string) (bool, error) {
	cmd, err := cmdDockerRunning(name)
	if err != nil {
		return false, err
	}
	var ok bool
	err = c.withSession(ctx, a, cred, func(ctx context.Context, s *session) error {
		out, res, err := s.output(ctx, cmd, 4<<10)
		if err != nil {
			return err
		}
		ok = res.exit == 0 && strings.TrimSpace(out) == "true"
		return nil
	})
	return ok, err
}

// ComposeProjectRunning — у проекта Compose есть хотя бы один запущенный контейнер.
func (c *Connector) ComposeProjectRunning(ctx context.Context, a inventory.Asset, cred gateway.Credential, project string) (bool, error) {
	cmd, err := cmdComposeRunning(project)
	if err != nil {
		return false, err
	}
	var ok bool
	err = c.withSession(ctx, a, cred, func(ctx context.Context, s *session) error {
		out, res, err := s.output(ctx, cmd, 64<<10)
		if err != nil {
			return err
		}
		ok = res.exit == 0 && strings.TrimSpace(out) != ""
		return nil
	})
	return ok, err
}
