package notify

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRoutesAllowMultipleDistinctChannels(t *testing.T) {
	p := Defaults()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Routes["critical"] = Channels{"email", "telegram"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Routes["critical"] = Channels{"email", "email"}
	if p.Validate() == nil {
		t.Fatal("allowed duplicate channels")
	}
	p = Defaults()
	p.Email = "x@example.org\r\nBcc: attacker@example.org"
	if p.Validate() == nil {
		t.Fatal("header injection")
	}
	p = Defaults()
	p.ChatID = "-100123456"
	if p.Validate() == nil {
		t.Fatal("shared chat leaks personal notifications")
	}
}
func TestMessagesAreLocalizedAndFallbackIsEnglish(t *testing.T) {
	e := Event{Kind: "cpu-hot", Severity: "critical"}
	en, ru, uk := e.Message("en"), e.Message("ru"), e.Message("uk")
	if en.Body == ru.Body || ru.Body == uk.Body || e.Message("invalid").Body != en.Body {
		t.Fatal(en, ru, uk)
	}
	if ru.Body != "Температура процессора достигла 80 °C." {
		t.Fatal(ru)
	}
}
func TestPushRejectsSSRFAndBadKeys(t *testing.T) {
	for _, endpoint := range []string{"http://fcm.googleapis.com/", "https://127.0.0.1/", "https://fcm.googleapis.com.evil.test/", "https://user:pass@fcm.googleapis.com/", "https://fcm.googleapis.com:444/"} {
		s := Subscription{Endpoint: endpoint}
		if s.Validate() == nil {
			t.Fatal(endpoint)
		}
	}
}
func TestSMTPRequiresEncryptedConnection(t *testing.T) {
	c := Config{SMTP: SMTP{Enabled: true, Host: "smtp.test", Port: 25, Security: "plain", From: "nas@example.org"}}
	if c.Validate() == nil {
		t.Fatal("plaintext smtp accepted")
	}
}

func TestLegacyRoutesRemainCompatible(t *testing.T) {
	var p Preferences
	if err := json.Unmarshal([]byte(`{"routes":{"info":"panel","warning":"push","error":"email","critical":"telegram"}}`), &p); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(p.Routes["info"]) != 0 || len(p.Routes["critical"]) != 1 || p.Routes["critical"][0] != "telegram" {
		t.Fatal(p)
	}
	raw, _ := json.Marshal(p)
	var decoded struct{ Routes map[string][]string }
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
}

type deliveryTransport func(*http.Request) (*http.Response, error)

func (f deliveryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestProviderResponses(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	status := 200
	http.DefaultTransport = deliveryTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" {
			t.Fatal(r.Method)
		}
		if r.URL.Host == "api.telegram.org" {
			var data map[string]any
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil || data["chat_id"] != "123" {
				t.Fatal(err)
			}
		} else if r.URL.Host != "fcm.googleapis.com" || r.Header.Get("Authorization") == "" {
			t.Fatal("invalid push request")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Header: http.Header{}}, nil
	})
	ctx := context.Background()
	cfg := Config{TelegramEnabled: true, TelegramToken: "test", Contact: "mailto:test@example.org"}
	if err := SendTelegram(ctx, cfg, "123", Message{}); err != nil {
		t.Fatal(err)
	}
	status = 429
	if err := SendTelegram(ctx, cfg, "123", Message{}); err == nil {
		t.Fatal("accepted rate limit")
	}
	private, public, err := NewPushKeys()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PrivateKey = private
	cfg.PublicKey = public
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub := Subscription{Endpoint: "https://fcm.googleapis.com/test"}
	sub.Keys.P256dh = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	sub.Keys.Auth = base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	for _, code := range []int{201, 404, 410, 503} {
		status = code
		err = SendPush(ctx, cfg, sub, Message{Body: "test"})
		if (code == 201) != (err == nil) || (code == 404 || code == 410) != (err == ErrExpired) {
			t.Fatal(code, err)
		}
	}
}
