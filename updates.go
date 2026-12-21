package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	aptCheck      = "/usr/lib/update-notifier/apt-check"
	cacheStamp    = "/var/lib/apt/periodic/update-success-stamp"
	rebootFlag    = "/run/reboot-required"
	cacheLifetime = 48 * time.Hour
	reminder      = 24 * time.Hour
)

// Only the security count affects notifications; normal upgrades are ignored.
// Failed probes are distinct from a successful zero count.
type ubuntuStatus struct {
	Security     int
	APTError     bool
	CacheWarning bool
	Reboot       bool
	RebootError  bool
}

type updateHistory struct {
	Status     ubuntuStatus
	Notified   time.Time
	RetryAfter time.Time
}

var aptCounts = regexp.MustCompile(`^([0-9]{1,9});([0-9]{1,9})$`)

func parseSecurity(out []byte) (int, bool) {
	parts := aptCounts.FindStringSubmatch(strings.TrimSpace(string(out)))
	if parts == nil {
		return 0, false
	}
	total, _ := strconv.Atoi(parts[1])
	security, _ := strconv.Atoi(parts[2])
	if security > total {
		return 0, false
	}
	return security, true
}

func checkUbuntu(ctx context.Context, now time.Time, checker, stamp, flag string) ubuntuStatus {
	var s ubuntuStatus
	// Read local APT metadata only. Don't pass systemd credentials or token
	// variables to the child process. apt-check prints total;security to stderr.
	probe, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probe, checker)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1"}
	out, err := cmd.CombinedOutput()
	if err == nil {
		var ok bool
		s.Security, ok = parseSecurity(out)
		s.APTError = !ok
	} else {
		s.APTError = true
	}

	info, err := os.Stat(stamp)
	s.CacheWarning = err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) > cacheLifetime || info.ModTime().After(now.Add(5*time.Minute))
	_, err = os.Stat(flag)
	s.Reboot = err == nil
	s.RebootError = err != nil && !errors.Is(err, os.ErrNotExist)
	return s
}

func (c config) updateText(s ubuntuStatus, now time.Time) string {
	header := "✅ Ubuntu · Нет ожидающих обновлений безопасности и запроса на перезагрузку"
	var lines []string
	switch {
	case s.Security > 0:
		header = "🛡 Ubuntu · Обновления безопасности"
	case s.Reboot:
		header = "🔄 Ubuntu · Требуется перезагрузка"
	case s.APTError || s.CacheWarning || s.RebootError:
		header = "⚠️ Ubuntu · Неполная проверка"
	}
	if s.APTError {
		lines = append(lines, "⚠️ Не удалось получить число обновлений безопасности. Проверьте apt-check.")
	} else if s.Security > 0 {
		lines = append(lines, fmt.Sprintf("По данным APT, пакетов с исправлениями безопасности: %d. Проверьте автообновления.", s.Security))
	} else if !s.CacheWarning && (s.Reboot || s.RebootError) {
		lines = append(lines, "По данным APT, ожидающих обновлений безопасности нет.")
	}
	if s.CacheWarning {
		lines = append(lines, "⚠️ Нет свежей отметки APT за 48 часов. Проверьте обновление списков пакетов.")
	}
	if s.RebootError {
		lines = append(lines, "⚠️ Не удалось проверить запрос на перезагрузку.")
	} else if s.Reboot {
		lines = append(lines, "Требуется перезагрузка сервера. Сначала дождитесь завершения установки пакетов.")
	} else if s.Security > 0 {
		lines = append(lines, "Ubuntu пока не запрашивает перезагрузку.")
	}
	return strings.Join(append([]string{header, c.stamp(now)}, lines...), "\n")
}

// The timer has a separate systemd user, state and lock. Re-sample on each
// run instead of replaying obsolete reboot requests after a network outage.
func (m *monitor) notifyUpdates(ctx context.Context, now time.Time, s ubuntuStatus) error {
	h := m.s.Updates
	if h == nil {
		h = &updateHistory{}
		m.s.Updates = h
	}
	if now.Before(h.RetryAfter) {
		return nil
	}
	if h.Status == s && (s == (ubuntuStatus{}) || now.Sub(h.Notified) < reminder) {
		return nil
	}

	wait, err := m.send(ctx, m.updateText(s, now))
	if err != nil {
		if wait > 0 {
			h.RetryAfter = now.Add(wait)
			if saveErr := m.save(); saveErr != nil {
				return saveErr
			}
		}
		return err
	}
	*h = updateHistory{Status: s, Notified: now}
	return m.save()
}

func (m *monitor) checkUpdates(ctx context.Context) error {
	now := time.Now()
	s := checkUbuntu(ctx, now, aptCheck, cacheStamp, rebootFlag)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.APTError || s.CacheWarning || s.RebootError {
		log.Print("проверка Ubuntu неполная")
	}
	return m.notifyUpdates(ctx, now, s)
}
