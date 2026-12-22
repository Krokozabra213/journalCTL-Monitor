package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	errRecord  = errors.New("не удалось разобрать метаданные journalctl")
	errState   = errors.New("не удалось прочитать или сохранить позицию журнала")
	errJournal = errors.New("journalctl остановился: проверьте доступ к системному журналу")
)

func parseConfig(name, addresses string) (config, error) {
	c := config{server: name}
	if !regexp.MustCompile(`^[a-zA-Z0-9._-]{1,63}$`).MatchString(name) {
		return c, errors.New("проверьте MONITOR_SERVER")
	}
	var err error
	c.zone, err = time.LoadLocation("Europe/Moscow")
	if err != nil {
		return c, errors.New("нет часового пояса Europe/Moscow")
	}
	for _, v := range strings.Fields(strings.ReplaceAll(addresses, ",", " ")) {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			ip, e := netip.ParseAddr(v)
			if e != nil || ip.Zone() != "" {
				return c, errors.New("некорректный доверенный IP")
			}
			ip = ip.Unmap()
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Bits() == 0 || p.Addr().Is4In6() {
			return c, errors.New("некорректная доверенная сеть")
		}
		c.trusted = append(c.trusted, p.Masked())
	}
	return c, nil
}

func readBot(dir string) (telegram, error) {
	if !filepath.IsAbs(dir) {
		return telegram{}, errors.New("не задан каталог systemd credentials")
	}
	token, e1 := os.ReadFile(filepath.Join(dir, "token"))
	id, e2 := os.ReadFile(filepath.Join(dir, "chat-id"))
	key, chat := strings.TrimSpace(string(token)), strings.TrimSpace(string(id))
	n, e3 := strconv.ParseInt(chat, 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || n <= 0 || strconv.FormatInt(n, 10) != chat ||
		!regexp.MustCompile(`^[0-9]+:[a-zA-Z0-9_-]{20,128}$`).MatchString(key) {
		return telegram{}, errors.New("нужны отдельный токен и положительный ID личного чата в systemd credentials")
	}
	return newTelegram(key, chat), nil
}

type monitor struct {
	config
	s    state
	dir  string
	send func(context.Context, string) (time.Duration, error)
}

func (m *monitor) save() error {
	b, err := json.Marshal(m.s)
	if err != nil {
		return errState
	}
	f, err := os.CreateTemp(m.dir, ".next-")
	if err != nil {
		return errState
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || os.Rename(f.Name(), filepath.Join(m.dir, "state.json")) != nil {
		return errState
	}
	dir, err := os.Open(m.dir)
	if err != nil {
		return errState
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errState
	}
	return nil
}

func (m *monitor) restore(now time.Time) error {
	b, err := os.ReadFile(filepath.Join(m.dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		m.s = state{Since: now.UnixMicro()}
		return m.save()
	}
	if err != nil || json.Unmarshal(b, &m.s) != nil || m.s.Since <= 0 || len(m.s.Seen) > seenLimit {
		return errState
	}
	return nil
}

func (m *monitor) deliver(ctx context.Context) error {
	if m.s.Pending == "" {
		return nil
	}
	if err := m.save(); err != nil {
		return err
	}
	backoff := 2 * time.Second
	for {
		wait, err := m.send(ctx, m.s.Pending)
		if err == nil {
			m.s.Pending = ""
			return m.save()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait = max(wait, backoff)
		log.Printf("%s; повтор через %v", err, wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

func (m *monitor) boot(ctx context.Context, id string, now time.Time) error {
	if id == "" {
		return errState
	}
	if err := m.deliver(ctx); err != nil {
		return err
	}
	if m.s.Boot == id {
		return nil
	}
	label := "🔄 Обнаружена новая загрузка сервера"
	if m.s.Boot == "" {
		label = "✅ Мониторинг SSH включён"
	}
	m.s.Boot = id
	m.s.Pending = label + "\n" + m.stamp(now)
	return m.deliver(ctx)
}

func journalArgs(s state) []string {
	a := []string{"--system", "--no-pager", "--follow", "--no-tail", "--output=json", "--output-fields=MESSAGE,_UID,_COMM,_SYSTEMD_UNIT,_TRANSPORT"}
	if s.Cursor != "" {
		a = append(a, "--after-cursor="+s.Cursor)
	} else {
		a = append(a, fmt.Sprintf("--since=@%d", s.Since/1000000))
	}
	return append(a, "_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth",
		"+", "_UID=0", "_SYSTEMD_UNIT=fail2ban.service", "_TRANSPORT=stdout")
}

// journalctl may exit successfully with no readable system journal. Check
// access to a single metadata record before announcing startup.
func journalReady(ctx context.Context) bool {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probe, "/usr/bin/journalctl", "--system", "--quiet", "--no-pager", "-n", "1", "--output=json", "--output-fields=__CURSOR")
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	var e entry
	return err == nil && json.Unmarshal(out, &e) == nil && e.Cursor != ""
}

func (m *monitor) follow(ctx context.Context) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(child, "/usr/bin/journalctl", journalArgs(m.s)...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0"}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return errJournal
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	return m.consume(ctx, out)
}

func (m *monitor) consume(ctx context.Context, out io.Reader) error {
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 65536), 1024*1024)
	nextSave := time.Now().Add(15 * time.Second)
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		if err := m.record(&m.s, scanner.Bytes()); err != nil {
			return err
		}
		if m.s.Pending != "" {
			if err := m.deliver(ctx); err != nil {
				return err
			}
		} else if time.Now().After(nextSave) {
			// Avoid fsync for every failed authentication during a burst.
			if err := m.save(); err != nil {
				return err
			}
			nextSave = time.Now().Add(15 * time.Second)
		}
	}
	if err := m.save(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errJournal
}

func run(ctx context.Context, mode string) error {
	c, err := parseConfig(os.Getenv("MONITOR_SERVER"), os.Getenv("MONITOR_TRUSTED"))
	if err != nil {
		return err
	}
	dir := os.Getenv("STATE_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return errState
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errState
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("каталог состояния уже занят")
	}
	bot, err := readBot(os.Getenv("CREDENTIALS_DIRECTORY"))
	if err != nil {
		return err
	}
	m := monitor{config: c, dir: dir, send: bot.send}
	if err = m.restore(time.Now()); err != nil {
		return err
	}
	if mode == "--network" {
		return m.watchNetwork(ctx)
	}
	if mode == "--updates" {
		return m.checkUpdates(ctx)
	}
	if !journalReady(ctx) {
		return errJournal
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return errState
	}
	if err = m.boot(ctx, strings.TrimSpace(string(b)), time.Now()); err != nil {
		return err
	}
	log.Print(title + ": наблюдение за SSH")
	return m.follow(ctx)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--demo" {
		c, err := parseConfig("demo", "192.0.2.1")
		if err != nil {
			log.Fatal(err)
		}
		var s state
		for _, ip := range []string{"192.0.2.1", "203.0.113.15"} {
			message, _ := json.Marshal("Accepted publickey for deploy from " + ip + " port 4567 ssh2")
			fmt.Println(c.alert(&s, entry{UID: "0", Command: "sshd", Message: message}, time.Now()))
		}
		fmt.Println(c.updateText(ubuntuStatus{Security: 3, Reboot: true}, time.Now()))
		return
	}
	var mode string
	if len(os.Args) == 2 {
		mode = os.Args[1]
	}
	if len(os.Args) > 2 || (len(os.Args) == 2 && mode != "--updates" && mode != "--network" && mode != "--network-check") {
		log.Fatal("journalctl-monitor [--demo|--updates|--network|--network-check]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if mode == "--network-check" {
		if readNetwork(ctx).missing != 0 {
			log.Fatal("network probes unavailable")
		}
		fmt.Println("Network probes OK")
		return
	}
	if err := run(ctx, mode); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
