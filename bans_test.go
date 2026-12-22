package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func banEvent(text string) entry {
	e := event("2026-12-22 08:19:00,333 fail2ban.actions        [1234]: NOTICE  " + text)
	e.Unit = "fail2ban.service"
	e.Source = "stdout"
	e.Command = "fail2ban-server"
	return e
}

func TestBanOnlyFromTrustedJournal(t *testing.T) {
	c := testConfig(t)
	now := time.Now()
	for _, line := range []string{"[sshd] Unban 192.0.2.1", "[sshd] Restore Ban 192.0.2.1", "[sshd] Reban 192.0.2.1",
		"[other] Ban 192.0.2.1", "[sshd] Ban 300.0.0.1", "[sshd] Ban 192.0.2.1\nextra", "[sshd] Ban 192.0.2.1 extra", "[sshd] Ban name"} {
		if c.alert(&state{}, banEvent(line), now) != "" {
			t.Fatal("untrusted line accepted")
		}
	}
	e := banEvent("[sshd] Ban 192.0.2.1")
	for _, change := range []func(*entry){
		func(e *entry) { e.UID = "1000" }, func(e *entry) { e.Unit = "nginx.service" }, func(e *entry) { e.Source = "syslog" },
	} {
		fake := e
		change(&fake)
		if c.alert(&state{}, fake, now) != "" {
			t.Fatal("impersonation")
		}
	}
	args := journalArgs(state{Since: now.UnixMicro()})
	i := slices.Index(args, "+")
	if i < 0 || !slices.Equal(args[i+1:], []string{"_UID=0", "_SYSTEMD_UNIT=fail2ban.service", "_TRANSPORT=stdout"}) {
		t.Fatal("incorrect journal selector")
	}
	if !slices.Contains(args, "--output-fields=MESSAGE,_UID,_COMM,_SYSTEMD_UNIT,_TRANSPORT") {
		t.Fatal("missing trusted metadata")
	}
}

func TestBanAlertsWithRestart(t *testing.T) {
	c := testConfig(t)
	dir := t.TempDir()
	now := time.Unix(100000, 0)
	var messages []string
	send := func(ctx context.Context, text string) (time.Duration, error) {
		messages = append(messages, text)
		return 0, nil
	}
	for i, offset := range []time.Duration{0, time.Minute, 9 * time.Minute, 10 * time.Minute} {
		m := monitor{config: c, dir: dir, send: send}
		if err := m.restore(now); err != nil {
			t.Fatal(err)
		}
		e := banEvent("[sshd] Ban 2001:db8::1")
		m.s.Pending = c.alert(&m.s, e, now.Add(offset))
		if err := m.deliver(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
		if i < 3 && len(messages) != 1 {
			t.Fatal("unexpected repeat")
		}
	}
	if len(messages) != 2 || !strings.Contains(messages[1], "блокировки: 3") || strings.Contains(messages[1], "2001:") || strings.Contains(messages[1], "fail2ban.actions") {
		t.Fatal("aggregation/privacy")
	}
}

func TestBanStreamMock(t *testing.T) {
	ch := make(chan string, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch <- r.PostFormValue("text")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	bot := telegram{client: srv.Client(), endpoint: srv.URL, chat: "1"}
	m := monitor{config: testConfig(t), dir: t.TempDir(), send: bot.send}
	if err := m.restore(time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	event := banEvent("[sshd] Ban 192.0.2.9")
	event.Micros = "101000000"
	event.Cursor = "test"
	raw, _ := json.Marshal(event)
	if err := m.consume(t.Context(), strings.NewReader(string(raw)+"\n"+string(raw)+"\n")); !errors.Is(err, errJournal) {
		t.Fatal("journal handling")
	}
	if len(ch) != 1 || !strings.Contains(<-ch, "Fail2Ban") {
		t.Fatal("missing or repeated notification")
	}
}
