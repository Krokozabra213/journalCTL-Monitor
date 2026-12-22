package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	samplePeriod    = 15 * time.Second
	networkReminder = 30 * time.Minute
	statusSocket    = "/run/leadogen-status.sock"
)

type fault uint8

const (
	noInterface fault = 1 << iota
	noTCP
	noNginx
	noApp
)

type sample struct {
	at                             time.Time
	bytes, packets, cookies, drops uint64
	accepts, requests, active      uint64
	missing                        fault
}

func number(s string) (uint64, bool) {
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

func (s *sample) readDevice(data, device string) bool {
	for line := range strings.Lines(data) {
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != device {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			return false
		}
		b, ok1 := number(fields[0])
		p, ok2 := number(fields[1])
		s.bytes, s.packets = b, p
		return ok1 && ok2
	}
	return false
}

func (s *sample) readTCP(data string) bool {
	// ListenOverflows can count the same drops as ListenDrops. Don't add them.
	var header []string
	for line := range strings.Lines(data) {
		if !strings.HasPrefix(line, "TcpExt:") {
			continue
		}
		f := strings.Fields(line)
		if header == nil {
			header = f
			continue
		}
		if len(header) != len(f) {
			return false
		}
		var a, b bool
		for i, name := range header {
			switch name {
			case "SyncookiesSent":
				s.cookies, a = number(f[i])
			case "ListenDrops":
				s.drops, b = number(f[i])
			}
		}
		return a && b
	}
	return false
}

func (s *sample) readStatus(body string) bool {
	f := strings.Fields(body)
	if len(f) != 16 || strings.Join(f[:2], " ") != "Active connections:" ||
		strings.Join(f[3:7], " ") != "server accepts handled requests" ||
		f[10] != "Reading:" || f[12] != "Writing:" || f[14] != "Waiting:" {
		return false
	}
	for _, i := range []int{2, 7, 8, 9, 11, 13, 15} {
		if _, ok := number(f[i]); !ok {
			return false
		}
	}
	s.active, _ = number(f[2])
	s.accepts, _ = number(f[7])
	s.requests, _ = number(f[9])
	return true
}

// Neither probe follows redirects or uses the environment's HTTP proxy.
func probe(ctx context.Context, socket string) (string, bool) {
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	url := "http://127.0.0.1:8080/healthz"
	if socket != "" {
		url = "http://localhost/status"
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	client := http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if socket == "" {
		return "", resp.StatusCode == http.StatusNoContent
	}
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	return string(data), err == nil && len(data) <= 1024
}

func readNetwork(ctx context.Context) sample {
	s := sample{at: time.Now()}
	dev, err := os.ReadFile("/proc/net/dev")
	if err != nil || !s.readDevice(string(dev), os.Getenv("MONITOR_INTERFACE")) {
		s.missing |= noInterface
	}
	tcp, err := os.ReadFile("/proc/net/netstat")
	if err != nil || !s.readTCP(string(tcp)) {
		s.missing |= noTCP
	}
	socket := os.Getenv("MONITOR_STATUS_SOCKET")
	if socket == "" {
		socket = statusSocket
	}
	if body, ok := probe(ctx, socket); !ok || !s.readStatus(body) {
		s.missing |= noNginx
	}
	if _, ok := probe(ctx, ""); !ok {
		s.missing |= noApp
	}
	return s
}

type observation struct {
	reasons    []string
	incomplete bool
}

func observe(prev, cur sample) observation {
	var o observation
	add := func(reason string) { o.reasons = append(o.reasons, reason) }
	if cur.missing&noInterface != 0 {
		add("Нет счётчиков сетевого интерфейса")
	}
	if cur.missing&noTCP != 0 {
		add("Нет счётчиков TCP")
	}
	if cur.missing&noNginx != 0 {
		add("Нет ответа от локальной статистики Nginx")
	}
	if cur.missing&noApp != 0 {
		add("Приложение не отвечает на проверку доступности")
	}
	if cur.missing&noNginx == 0 && cur.active >= 150 {
		add(fmt.Sprintf("Соединений Nginx: %d", cur.active))
	}
	elapsed := cur.at.Sub(prev.at)
	// A restart, source outage or sampling gap is not evidence of recovery.
	if elapsed < samplePeriod/2 || elapsed > 3*samplePeriod {
		o.incomplete = true
		return o
	}
	rate := func(source fault, now, old uint64, scale, threshold float64, label string) {
		if (cur.missing|prev.missing)&source != 0 || now < old {
			o.incomplete = true
			return
		}
		v := float64(now-old) * scale / elapsed.Seconds()
		if v >= threshold {
			add(fmt.Sprintf("%s: %.0f", label, v))
		}
	}
	rate(noInterface, cur.bytes, prev.bytes, 8e-6, 100, "Входящий трафик, Мбит/с")
	rate(noInterface, cur.packets, prev.packets, 1, 10000, "Входящих пакетов/с")
	rate(noTCP, cur.cookies, prev.cookies, 1, 5, "SYN cookies/с")
	rate(noTCP, cur.drops, prev.drops, 1, 1, "Отброшено подключений TCP/с")
	rate(noNginx, cur.accepts, prev.accepts, 1, 100, "Новых соединений Nginx/с")
	rate(noNginx, cur.requests, prev.requests, 1, 100, "Запросов Nginx/с")
	return o
}

// Persist only delivery state. Counters never cross a reboot or process restart.
type networkHistory struct {
	Active               bool
	Notified, RetryAfter time.Time
}

type streak struct{ bad, good int }

func (m *monitor) networkStep(ctx context.Context, st *streak, now time.Time, o observation) error {
	if m.s.Network == nil {
		m.s.Network = &networkHistory{}
	}
	h := m.s.Network
	active := len(o.reasons) > 0
	if active {
		st.good = 0
		st.bad++
	} else {
		st.bad = 0
		if o.incomplete {
			st.good = 0
			return nil
		}
		st.good++
	}
	if now.Before(h.RetryAfter) || active && st.bad < 2 || !active && st.good < 4 {
		return nil
	}
	if active == h.Active && (!active || now.Sub(h.Notified) < networkReminder) {
		return nil
	}
	// Prevent flapping from generating a stream of incident/recovery pairs.
	if active && !h.Active && !h.Notified.IsZero() && now.Sub(h.Notified) < 2*time.Minute {
		return nil
	}
	text := "✅ Сетевые показатели и локальные проверки вернулись в норму\n" + m.stamp(now)
	if active {
		text = "⚠️ Высокая нагрузка или сбой сетевой проверки\n" + m.stamp(now) + "\n" + strings.Join(o.reasons, "\n") + "\nЭто не подтверждение DDoS. Проверьте доступность сайта и статистику VPS."
	}
	wait, err := m.send(ctx, text)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h.RetryAfter = now.Add(max(wait, time.Minute))
		log.Print("уведомление о сети не подтверждено; повторная проверка отложена")
	} else {
		*h = networkHistory{Active: active, Notified: now}
	}
	return m.save()
}

func (m *monitor) watchNetwork(ctx context.Context) error {
	if os.Getenv("MONITOR_INTERFACE") == "" {
		return errors.New("не задан MONITOR_INTERFACE")
	}
	ticker := time.NewTicker(samplePeriod)
	defer ticker.Stop()
	var prev sample
	var st streak
	for {
		cur := readNetwork(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := m.networkStep(ctx, &st, time.Now(), observe(prev, cur)); err != nil {
			return err
		}
		prev = cur
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
