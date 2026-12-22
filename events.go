package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

const (
	title            = "JournalCtl Monitor"
	failureThreshold = 5
	window           = 5 * time.Minute
	seenLimit        = 256
)

type config struct {
	server  string
	trusted []netip.Prefix
	zone    *time.Location
}

// Only fields selected by journalctl. Never copy MESSAGE into logs or alerts.
type entry struct {
	Cursor  string          `json:"__CURSOR"`
	Micros  string          `json:"__REALTIME_TIMESTAMP"`
	UID     string          `json:"_UID"`
	Command string          `json:"_COMM"`
	Unit    string          `json:"_SYSTEMD_UNIT"`
	Source  string          `json:"_TRANSPORT"`
	Message json.RawMessage `json:"MESSAGE"`
}

// One pending notification is sufficient: the next record stays in journald
// until the previous one is acknowledged. No SSH keys or full journal lines.
type state struct {
	Since         int64
	Cursor        string
	Boot          string
	Seen          []string
	WindowStart   int64
	Failures      int
	LastBanNotice int64 `json:",omitempty"`
	MutedBans     int   `json:",omitempty"`
	Pending       string
	Updates       *updateHistory  `json:",omitempty"`
	Network       *networkHistory `json:",omitempty"`
}

var (
	login    = regexp.MustCompile(`^Accepted ([a-zA-Z0-9_./-]{1,48}) for ([^[:space:]]+) from ([0-9a-fA-F.:]+) port [0-9]{1,5} ssh2(:|$)`)
	userName = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)
	failure  = regexp.MustCompile(`^(Failed [a-zA-Z0-9_./-]+ for |Invalid user ).* from [0-9a-fA-F.:]+ port [0-9]{1,5}( |$)`)
	banLine  = regexp.MustCompile(`^(?:[0-9-]+ [0-9:,.]+ +)?fail2ban\.actions +\[[0-9]+\]: +NOTICE +\[sshd\] Ban ([0-9a-fA-F.:]+)$`)
)

func (c config) stamp(at time.Time) string {
	return fmt.Sprintf("%s\nСервер: %s\nВремя: %s МСК", title, c.server, at.In(c.zone).Format("02.01.2006 15:04:05"))
}

func (c config) alert(s *state, e entry, at time.Time) string {
	if e.UID != "0" {
		return ""
	}
	var message string
	if json.Unmarshal(e.Message, &message) != nil || strings.ContainsAny(message, "\r\n") {
		return ""
	}
	if e.Unit == "fail2ban.service" {
		if e.Source != "stdout" {
			return ""
		}
		match := banLine.FindStringSubmatch(message)
		if match == nil {
			return ""
		}
		if _, err := netip.ParseAddr(match[1]); err != nil {
			return ""
		}
		// Never forward the source IP, action output or raw journal record.
		t := at.Unix()
		if s.LastBanNotice > 0 && t >= s.LastBanNotice && t-s.LastBanNotice < 600 {
			s.MutedBans++
			return ""
		}
		n := s.MutedBans + 1
		s.LastBanNotice, s.MutedBans = t, 0
		return fmt.Sprintf("🛡 Fail2Ban · блокировка SSH\n%s\nНовых событий блокировки: %d. Только SSH, не сайт.", c.stamp(at), n)
	}
	if !slices.Contains([]string{"sshd", "sshd-session", "sshd-auth"}, e.Command) {
		return ""
	}
	m := login.FindStringSubmatch(message)
	if m == nil {
		if !failure.MatchString(message) {
			return ""
		}
		if s.Failures == 0 || at.Unix() < s.WindowStart || at.Unix()-s.WindowStart >= int64(window.Seconds()) {
			s.WindowStart = at.Unix()
			s.Failures = 0
		}
		s.Failures++
		if s.Failures != failureThreshold {
			return ""
		}
		return fmt.Sprintf("⚠️ Серия ошибок SSH\n%s\nНе менее %d событий за 5 минут. Проверьте журнал.", c.stamp(at), failureThreshold)
	}
	ip, err := netip.ParseAddr(m[3])
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	addr := ip.String()
	known := slices.Contains(s.Seen, addr)
	trusted := slices.ContainsFunc(c.trusted, func(p netip.Prefix) bool { return p.Contains(ip) })
	if !known {
		if len(s.Seen) >= seenLimit {
			s.Seen = s.Seen[1:]
		}
		s.Seen = append(s.Seen, addr)
	}
	status := "🟠 SSH-вход · IP не в списке доверенных"
	switch {
	case m[2] == "root":
		status = "🚨 SSH-вход под root"
	case trusted:
		status = "🟢 SSH-вход · доверенная сеть"
	case !known:
		status = "🚨 SSH-вход · новый IP"
	}
	user := m[2]
	if !userName.MatchString(user) {
		user = "нестандартное имя"
	}
	method := m[1]
	if method == "publickey" {
		method = "SSH-ключ"
	}
	return fmt.Sprintf("%s\n%s\nПользователь: %s\nIP: %s\nВход: %s", status, c.stamp(at), user, addr, method)
}

func (c config) record(s *state, line []byte) error {
	var e entry
	if json.Unmarshal(line, &e) != nil || e.Cursor == "" || len(e.Cursor) > 4096 || strings.ContainsRune(e.Cursor, 0) {
		return errRecord
	}
	t, err := strconv.ParseInt(e.Micros, 10, 64)
	if err != nil || t <= 0 {
		return errRecord
	}
	if e.Cursor == s.Cursor || t < s.Since {
		return nil
	}
	s.Cursor = e.Cursor
	s.Pending = c.alert(s, e, time.UnixMicro(t))
	return nil
}
