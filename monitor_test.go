package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T) config {
	t.Helper()
	c, err := parseConfig("demo", "192.0.2.1,2001:db8:1::/48")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func event(text string) entry {
	raw, _ := json.Marshal(text)
	return entry{UID: "0", Command: "sshd", Message: raw}
}

func TestLogin(t *testing.T) {
	c := testConfig(t)
	s := state{}
	now := time.Date(2026, 1, 1, 23, 5, 0, 0, time.UTC)
	for _, tc := range []struct{ user, ip, method, cmd, status string }{
		{"deploy", "203.0.113.8", "publickey", "sshd", "новый IP"},
		{"deploy", "203.0.113.8", "publickey", "sshd-session", "не в списке"},
		{"deploy", "::ffff:192.0.2.1", "publickey", "sshd", "доверенная сеть"},
		{"deploy", "2001:db8:1::42", "publickey", "sshd", "доверенная сеть"},
		{"root", "192.0.2.1", "password", "sshd", "под root"},
		{"deploy", "2001:db8:2::1", "keyboard-interactive/pam", "sshd-auth", "новый IP"},
	} {
		e := event(fmt.Sprintf("Accepted %s for %s from %s port 44513 ssh2: ED25519 private-marker", tc.method, tc.user, tc.ip))
		e.Command = tc.cmd
		msg := c.alert(&s, e, now)
		for _, part := range []string{title, tc.status, "02.01.2026 02:05:00 МСК", tc.user, strings.TrimPrefix(tc.ip, "::ffff:")} {
			if !strings.Contains(msg, part) {
				t.Fatalf("missing %s", part)
			}
		}
		if strings.Contains(msg, "private-marker") || strings.Contains(msg, "44513") {
			t.Fatal("leaked original message")
		}
	}
	for i := 0; i < seenLimit+1; i++ {
		c.alert(&s, event(fmt.Sprintf("Accepted publickey for deploy from 2001:db8::%x port 22 ssh2", i)), now)
	}
	if len(s.Seen) != seenLimit {
		t.Fatal("unbounded IP history")
	}
}

func TestRejectImpersonation(t *testing.T) {
	c := testConfig(t)
	var s state
	valid := "Accepted publickey for deploy from 192.0.2.1 port 42 ssh2"
	fakeUser := event(valid)
	fakeUser.UID = "1000"
	other := event(valid)
	other.Command = "logger"
	for _, e := range []entry{fakeUser, other, event("prefix " + valid), event(valid + "\nspoof"), event(strings.Replace(valid, "192.0.2.1", "999.999.999.999", 1)), event("pam_unix(sshd:session): session opened"), {UID: "0", Command: "sshd", Message: json.RawMessage("[1,2]")}} {
		if c.alert(&s, e, time.Now()) != "" {
			t.Fatal("unexpected notification")
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "unknown", "10.0.0.0/45"} {
		if _, err := parseConfig("demo", bad); err == nil {
			t.Fatal("invalid allowlist")
		}
	}
	if _, err := parseConfig("bad\nname", ""); err == nil {
		t.Fatal("invalid label")
	}
}

func TestFailures(t *testing.T) {
	c := testConfig(t)
	var s state
	e := event("Failed password for invalid user injected from 192.0.2.1 port 5012 ssh2")
	base := time.Unix(1000, 0)
	for i := 0; i < 100; i++ {
		msg := c.alert(&s, e, base.Add(time.Duration(i)*time.Second))
		if (msg != "") != (i == 4) || strings.Contains(msg, "injected") {
			t.Fatal("wrong failure aggregation")
		}
	}
	if c.alert(&s, event("Invalid user test from 203.0.113.15 port 3333"), base.Add(window)) != "" || s.Failures != 1 {
		t.Fatal("window not reset")
	}
}

func recordFor(n int64) []byte {
	e := event("Accepted publickey for deploy from 203.0.113.12 port 23 ssh2: private-marker")
	e.Micros = strconv.FormatInt(n, 10)
	e.Cursor = "s=" + e.Micros
	out, _ := json.Marshal(e)
	return out
}

func TestDurableCheckpoint(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1000, 5e6)
	calls := 0
	m := monitor{dir: t.TempDir(), config: testConfig(t)}
	m.send = func(_ context.Context, s string) (time.Duration, error) { calls++; return 0, nil }
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(m.restore(now))
	if !slices.Contains(journalArgs(m.s), "--since=@1000") {
		t.Fatal("wrong initial boundary")
	}
	check(m.boot(ctx, "boot1", now))
	check(m.boot(ctx, "boot1", now))
	if calls != 1 {
		t.Fatal("duplicate startup")
	}
	check(m.record(&m.s, recordFor(now.UnixMicro()-1)))
	if m.s.Pending != "" {
		t.Fatal("old login sent")
	}
	line := recordFor(now.UnixMicro() + 1)
	check(m.record(&m.s, line))
	interrupted, cancel := context.WithCancel(ctx)
	m.send = func(context.Context, string) (time.Duration, error) { cancel(); return 0, errDelivery }
	if !errors.Is(m.deliver(interrupted), context.Canceled) {
		t.Fatal("should stop")
	}
	f := filepath.Join(m.dir, "state.json")
	st, err := os.Stat(f)
	check(err)
	raw, err := os.ReadFile(f)
	check(err)
	if st.Mode().Perm() != 0600 || strings.Contains(string(raw), "private-marker") {
		t.Fatal("unsafe state")
	}
	recovered := monitor{dir: m.dir, config: m.config}
	check(recovered.restore(now.Add(time.Hour)))
	if recovered.s.Pending == "" || !slices.Contains(journalArgs(recovered.s), "--after-cursor="+m.s.Cursor) {
		t.Fatal("lost pending job")
	}
	var messages []string
	recovered.send = func(_ context.Context, s string) (time.Duration, error) {
		messages = append(messages, s)
		return 0, nil
	}
	check(recovered.boot(ctx, "boot2", now.Add(time.Hour)))
	check(recovered.record(&recovered.s, line))
	check(recovered.deliver(ctx))
	if len(messages) != 2 || !strings.Contains(messages[0], "SSH-вход") || !strings.Contains(messages[1], "загрузка") {
		t.Fatal("wrong replay")
	}
	check(recovered.restore(now))
	if recovered.s.Pending != "" {
		t.Fatal("repeated acknowledged alert")
	}
	check(os.WriteFile(f, []byte("{"), 0600))
	if !errors.Is(recovered.restore(now), errState) {
		t.Fatal("corrupt state reset")
	}
}

func TestTelegramLocalOnly(t *testing.T) {
	for _, test := range []struct {
		code int
		body string
		wait time.Duration
		want error
	}{
		{200, `{"ok":true}`, 0, nil},
		{200, "not JSON", 0, errDelivery},
		{429, `{"ok":false,"parameters":{"retry_after":33}}`, 33 * time.Second, errDelivery},
		{403, `{"ok":false,"description":"private-marker"}`, time.Minute, errRecipient},
		{502, "private-marker", 0, errDelivery},
		{307, "", 0, errDelivery},
	} {
		t.Run(strconv.Itoa(test.code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/sendMessage" || r.Method != "POST" || r.PostFormValue("chat_id") != "123" || r.PostFormValue("text") != "demo" || r.PostFormValue("protect_content") != "true" {
					t.Error("wrong recipient, redirect or payload")
				}
				if test.code == 307 {
					w.Header().Set("Location", "/other")
				}
				w.WriteHeader(test.code)
				fmt.Fprint(w, test.body)
			}))
			defer srv.Close()
			b := newTelegram("mock", "123")
			b.endpoint = srv.URL + "/sendMessage"
			wait, err := b.send(context.Background(), "demo")
			if wait != test.wait || err != test.want {
				t.Fatal("unexpected handling of Telegram response")
			}
		})
	}
	b := newTelegram("mock", "123")
	b.endpoint = "://private-marker"
	if _, err := b.send(context.Background(), "demo"); err != errDelivery {
		t.Fatal("URL not redacted")
	}
}

func TestCredentials(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "token"), []byte("123:"+strings.Repeat("x", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"-100", "0", "123\n456", "123"} {
		if err := os.WriteFile(filepath.Join(d, "chat-id"), []byte(id), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := readBot(d)
		if (err == nil) != (id == "123") {
			t.Fatal("wrong chat ID validation")
		}
	}
}

func TestStreamThroughTelegram(t *testing.T) {
	// No network outside the test process and no access to the host journal.
	messages := make(chan string, 5)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		messages <- r.PostFormValue("text")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	b := newTelegram("mock", "123")
	b.endpoint = srv.URL + "/sendMessage"
	m := monitor{dir: t.TempDir(), config: testConfig(t), send: b.send}
	start := time.Unix(100, 0)
	if err := m.restore(start); err != nil {
		t.Fatal(err)
	}
	var stream strings.Builder
	for _, n := range []int64{-1, 1, 1, 2} {
		stream.Write(recordFor(start.UnixMicro() + n))
		stream.WriteByte('\n')
	}
	if err := m.consume(context.Background(), strings.NewReader(stream.String())); !errors.Is(err, errJournal) {
		t.Fatal("EOF must trigger systemd restart")
	}
	if len(messages) != 2 || !strings.Contains(<-messages, "новый IP") || !strings.Contains(<-messages, "не в списке") {
		t.Fatal("bad stream delivery")
	}
	if err := m.restore(start); err != nil || m.s.Pending != "" || m.s.Cursor != "s=100000002" {
		t.Fatal("wrong checkpoint")
	}
	if err := m.consume(context.Background(), strings.NewReader("private-marker\n")); !errors.Is(err, errRecord) {
		t.Fatal("bad record handling")
	}
}

func TestJournalSelection(t *testing.T) {
	args := journalArgs(state{Cursor: "s=synthetic"})
	for _, required := range []string{"--system", "--follow", "--no-tail", "--after-cursor=s=synthetic", "_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"} {
		if !slices.Contains(args, required) {
			t.Fatalf("missing %s", required)
		}
	}
}
