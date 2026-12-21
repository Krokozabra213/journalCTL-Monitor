package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type telegram struct {
	client         *http.Client
	endpoint, chat string
}

func newTelegram(token, chat string) telegram {
	return telegram{
		client:   &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		endpoint: "https://api.telegram.org/bot" + token + "/sendMessage", chat: chat,
	}
}

var (
	errDelivery  = errors.New("нет подтверждения Telegram")
	errRecipient = errors.New("проверьте токен, личный chat ID и /start")
)

// Do not propagate transport errors (URLs contain a token), or Telegram's
// description/response text (may contain user data).
func (b telegram) send(ctx context.Context, text string) (time.Duration, error) {
	form := url.Values{"chat_id": {b.chat}, "text": {text}, "protect_content": {"true"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, errDelivery
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, errDelivery
	}
	defer resp.Body.Close()
	var result struct {
		OK         bool `json:"ok"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	ok := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result) == nil
	if resp.StatusCode == 200 && ok && result.OK {
		return 0, nil
	}
	switch resp.StatusCode {
	case 400, 401, 403, 404:
		return time.Minute, errRecipient
	case 429:
		if ok && result.Parameters.RetryAfter > 0 {
			return time.Duration(result.Parameters.RetryAfter) * time.Second, errDelivery
		}
	}
	return 0, errDelivery
}
