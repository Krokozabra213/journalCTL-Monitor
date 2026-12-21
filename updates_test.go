package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAPTCounts(t *testing.T) {
	for _, tc := range []struct {
		out   string
		count int
		ok    bool
	}{
		{"0;0", 0, true}, {"13;0\n", 0, true}, {"17;5", 5, true}, {"2;2", 2, true},
		{"", 0, false}, {"1;3", 0, false}, {"3;-1", 0, false}, {"3;", 0, false},
		{"3;2;1", 0, false}, {"warning\n0;0", 0, false}, {"123456789012345;0", 0, false},
	} {
		n, ok := parseSecurity([]byte(tc.out))
		if n != tc.count || ok != tc.ok {
			t.Errorf("%q got (%d,%t)", tc.out, n, ok)
		}
	}
}

func TestUbuntuProbes(t *testing.T) {
	dir := t.TempDir()
	path := func(s string) string { return filepath.Join(dir, s) }
	now := time.Now()
	write := func(file, data string) {
		t.Helper()
		if err := os.WriteFile(path(file), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("stamp", "")
	write("apt-check", "#!/bin/sh\n[ -z \"$CREDENTIALS_DIRECTORY\" ] || exit 1\nprintf '15;4' >&2\n")
	t.Setenv("CREDENTIALS_DIRECTORY", "not-inherited")
	read := func() ubuntuStatus {
		return checkUbuntu(context.Background(), now, path("apt-check"), path("stamp"), path("flag"))
	}
	if s := read(); s != (ubuntuStatus{Security: 4}) {
		t.Fatal(s)
	}
	write("flag", "")
	if s := read(); s != (ubuntuStatus{Security: 4, Reboot: true}) {
		t.Fatal(s)
	}
	write("apt-check", "#!/bin/sh\necho '0;0' >&2\nexit 1\n")
	if s := read(); s != (ubuntuStatus{APTError: true, Reboot: true}) {
		t.Fatal(s)
	}
	write("apt-check", "#!/bin/sh\necho 'private-marker' >&2\n")
	if s := read(); !s.APTError || !s.Reboot || strings.Contains(testConfig(t).updateText(s, now), "private-marker") {
		t.Fatal("untrusted output")
	}
	if err := os.Remove(path("apt-check")); err != nil {
		t.Fatal(err)
	}
	if s := read(); !s.APTError || !s.Reboot {
		t.Fatal(s)
	}
	write("apt-check", "#!/bin/sh\necho '4;0' >&2\n")
	old := now.Add(-49 * time.Hour)
	if err := os.Chtimes(path("stamp"), old, old); err != nil {
		t.Fatal(err)
	}
	if s := read(); s != (ubuntuStatus{CacheWarning: true, Reboot: true}) {
		t.Fatal(s)
	}
	s := checkUbuntu(context.Background(), now, path("apt-check"), path("missing"), path("flag/child"))
	if !s.RebootError || !s.CacheWarning || strings.Contains(testConfig(t).updateText(s, now), "✅") {
		t.Fatal(s)
	}
}

func TestUpdateNotifications(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	dir := t.TempDir()
	var messages []string
	send := func(_ context.Context, msg string) (time.Duration, error) {
		messages = append(messages, msg)
		return 0, nil
	}
	check := func(offset time.Duration, s ubuntuStatus, want string) {
		t.Helper()
		// Each invocation is a fresh oneshot process using the persisted state.
		m := monitor{dir: dir, config: testConfig(t), send: send}
		if err := m.restore(now.Add(offset)); err != nil {
			t.Fatal(err)
		}
		n := len(messages)
		if err := m.notifyUpdates(ctx, now.Add(offset), s); err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if len(messages) != n {
				t.Fatal("unexpected repeat")
			}
		} else if len(messages) != n+1 || !strings.Contains(messages[n], want) || !strings.Contains(messages[n], "МСК") {
			t.Fatalf("missing notification: %s", want)
		}
	}
	check(0, ubuntuStatus{}, "")
	check(time.Hour, ubuntuStatus{Security: 3}, "безопасности: 3")
	check(2*time.Hour, ubuntuStatus{Security: 3}, "")
	check(25*time.Hour, ubuntuStatus{Security: 3}, "безопасности: 3")
	check(26*time.Hour, ubuntuStatus{Security: 2, Reboot: true}, "Требуется перезагрузка")
	if !strings.Contains(messages[len(messages)-1], "безопасности: 2") {
		t.Fatal("missing count")
	}
	check(27*time.Hour, ubuntuStatus{Reboot: true}, "Требуется перезагрузка")
	check(28*time.Hour, ubuntuStatus{Reboot: true}, "")
	check(29*time.Hour, ubuntuStatus{APTError: true}, "Неполная проверка")
	check(30*time.Hour, ubuntuStatus{CacheWarning: true}, "48 часов")
	check(31*time.Hour, ubuntuStatus{}, "✅")
	check(57*time.Hour, ubuntuStatus{}, "")
}

func TestUpdateRetry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	calls := 0
	send := func(_ context.Context, text string) (time.Duration, error) {
		calls++
		if calls == 1 {
			return time.Hour, errDelivery
		}
		if strings.Contains(text, "Требуется перезагрузка") {
			t.Fatal("obsolete reboot alert")
		}
		return 0, nil
	}
	runOnce := func(at time.Time, s ubuntuStatus) error {
		m := monitor{dir: dir, config: testConfig(t), send: send}
		if err := m.restore(at); err != nil {
			t.Fatal(err)
		}
		return m.notifyUpdates(context.Background(), at, s)
	}
	if !errors.Is(runOnce(now, ubuntuStatus{Reboot: true}), errDelivery) {
		t.Fatal("lost error")
	}
	if runOnce(now.Add(30*time.Minute), ubuntuStatus{Security: 2}) != nil || calls != 1 {
		t.Fatal("ignored retry_after")
	}
	if runOnce(now.Add(time.Hour), ubuntuStatus{Security: 2}) != nil || calls != 2 {
		t.Fatal("missing fresh status")
	}
	if runOnce(now.Add(90*time.Minute), ubuntuStatus{Security: 2}) != nil || calls != 2 {
		t.Fatal("duplicate")
	}
}
