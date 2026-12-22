package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const stub = "Active connections: 17 \nserver accepts handled requests\n 505 504 1001 \nReading: 1 Writing: 3 Waiting: 13 \n"

func TestNetworkCounters(t *testing.T) {
	var s sample
	dev := "  lo: 9000000 92000 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n eth0: 1234567 201 0 0 0 0 0 0 444 15 0 0 0 0 0 0\n"
	if !s.readDevice(dev, "eth0") || s.bytes != 1234567 || s.packets != 201 ||
		s.readDevice(dev, "eth") || s.readDevice("eth0: 1", "eth0") {
		t.Fatal("device selection")
	}
	if !s.readTCP("TcpExt: ListenDrops Other SyncookiesSent\nTcpExt: 7 11 9\n") || s.drops != 7 || s.cookies != 9 ||
		s.readTCP("TcpExt: ListenDrops\nTcpExt: 7") || s.readTCP("TcpExt: SyncookiesSent ListenDrops\nTcpExt: 1 -2") {
		t.Fatal("TCP counter selection")
	}
	if !s.readStatus(stub) || s.active != 17 || s.requests != 1001 || s.accepts != 505 {
		t.Fatal("status parsing")
	}
	for _, bad := range []string{"", stub + " extra", strings.Replace(stub, "1001", "marker", 1)} {
		if s.readStatus(bad) {
			t.Fatal("invalid status")
		}
	}
}

func TestUnixProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			t.Error("wrong path")
		}
		w.Write([]byte(stub))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	text, ok := probe(t.Context(), path)
	if !ok || text != stub {
		t.Fatal("probe")
	}
	if _, ok := probe(t.Context(), path+"missing"); ok {
		t.Fatal("missing socket")
	}
}

func TestNetworkRates(t *testing.T) {
	prev := sample{at: time.Now()}
	cur := sample{at: prev.at.Add(samplePeriod), bytes: 187500000, packets: 150000, cookies: 75, drops: 15, requests: 1500, accepts: 1500, active: 150}
	if got := observe(prev, cur); len(got.reasons) != 7 || got.incomplete {
		t.Fatalf("thresholds: %+v", got)
	}
	prev.at = cur.at.Add(-2 * samplePeriod)
	cur.active = 1
	if got := observe(prev, cur); len(got.reasons) != 0 || got.incomplete {
		t.Fatal("elapsed time")
	}
	prev.requests = 90000
	if got := observe(prev, cur); len(got.reasons) != 0 || !got.incomplete {
		t.Fatal("counter reset")
	}
	prev.requests = 0
	prev.missing = noNginx
	cur.requests = 90000
	if got := observe(prev, cur); len(got.reasons) != 0 || !got.incomplete {
		t.Fatal("missing baseline")
	}
	cur.missing = noInterface | noTCP | noNginx | noApp
	if got := observe(prev, cur); len(got.reasons) != 4 || !got.incomplete {
		t.Fatal("missing probes")
	}
	cur.missing = 0
	prev.at = cur.at.Add(-time.Hour)
	if got := observe(prev, cur); len(got.reasons) != 0 || !got.incomplete {
		t.Fatal("resume gap")
	}
}

func TestNetworkNotifications(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	var messages []string
	m := &monitor{config: testConfig(t), dir: dir, send: func(_ context.Context, msg string) (time.Duration, error) {
		messages = append(messages, msg)
		return 0, nil
	}}
	if err := m.restore(now); err != nil {
		t.Fatal(err)
	}
	bad := observe(sample{at: now}, sample{at: now.Add(samplePeriod), requests: 4500})
	good := observation{}
	var st streak
	step := func(o observation, want int) {
		t.Helper()
		now = now.Add(samplePeriod)
		if err := m.networkStep(t.Context(), &st, now, o); err != nil {
			t.Fatal(err)
		}
		if len(messages) != want {
			t.Fatalf("got %d want %d", len(messages), want)
		}
	}
	step(bad, 0)
	step(good, 0)
	step(bad, 0)
	step(bad, 1)
	if !strings.Contains(messages[0], "300") || !strings.Contains(messages[0], "МСК") || strings.Contains(messages[0], "192.0.2.") {
		t.Fatal("unexpected message")
	}
	m.s = state{}
	if err := m.restore(now); err != nil {
		t.Fatal(err)
	}
	st = streak{}
	step(bad, 1)
	step(bad, 1)
	now = now.Add(networkReminder)
	step(bad, 2)
	for range 3 {
		step(good, 2)
	}
	step(observation{incomplete: true}, 2)
	for range 3 {
		step(good, 2)
	}
	step(good, 3)
	step(good, 3)
	if !strings.Contains(messages[2], "✅") {
		t.Fatal("no recovery")
	}
	step(bad, 3)
	step(bad, 3)
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || strings.Contains(string(raw), "Запросов") {
		t.Fatal("state must not persist counters or alert text")
	}
}

func TestNetworkRetry(t *testing.T) {
	called := 0
	m := &monitor{config: testConfig(t), dir: t.TempDir(), send: func(context.Context, string) (time.Duration, error) {
		called++
		if called == 1 {
			return 5 * time.Minute, errors.New("temporary")
		}
		return 0, nil
	}}
	now := time.Now()
	if err := m.restore(now); err != nil {
		t.Fatal(err)
	}
	var st streak
	for i := range 23 {
		when := now.Add(time.Duration(i) * samplePeriod)
		if err := m.networkStep(t.Context(), &st, when, observation{reasons: []string{"test"}}); err != nil {
			t.Fatal(err)
		}
		if i > 0 && i < 21 && called != 1 {
			t.Fatal("ignored retry_after")
		}
	}
	if called != 2 || !m.s.Network.Active {
		t.Fatal("retry not acknowledged")
	}
}

func TestNetworkTelegramMock(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		text := r.FormValue("text")
		if !strings.Contains(text, "Nginx") || !strings.Contains(text, "МСК") || strings.Contains(text, "marker") || strings.Contains(text, "192.0.2.") || r.FormValue("protect_content") != "true" {
			t.Error("wrong alert")
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	bot := telegram{client: server.Client(), endpoint: server.URL, chat: "1"}
	m := monitor{dir: t.TempDir(), config: testConfig(t), send: bot.send}
	st := streak{}
	now := time.Now()
	if err := m.restore(now); err != nil {
		t.Fatal(err)
	}
	s := sample{at: now}
	if s.readStatus("marker") {
		t.Fatal("untrusted response")
	}
	s.missing = noNginx
	for i := range 5 {
		if err := m.networkStep(t.Context(), &st, now.Add(time.Duration(i)*samplePeriod), observe(sample{}, s)); err != nil {
			t.Fatal(err)
		}
	}
	if count.Load() != 1 {
		t.Fatal("expected one Telegram request")
	}
}
