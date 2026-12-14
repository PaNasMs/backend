package homeassistant

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type result struct{ mqtt.Token }

func (result) Done() <-chan struct{}          { done := make(chan struct{}); close(done); return done }
func (result) Error() error                   { return nil }
func (result) WaitTimeout(time.Duration) bool { return true }

type publisher struct {
	mqtt.Client
	messages []string
	stop     context.CancelFunc
}

func (p *publisher) Connect() mqtt.Token { return result{} }
func (p *publisher) Disconnect(uint)     {}
func (p *publisher) Publish(topic string, qos byte, retain bool, payload any) mqtt.Token {
	label := topic
	if retain {
		label += " retained"
	}
	if text, ok := payload.(string); ok {
		label += " " + text
	}
	p.messages = append(p.messages, label)
	if strings.HasSuffix(topic, "/availability") {
		p.stop()
	}
	return result{}
}

func TestMonitoringOnlyDiscovery(t *testing.T) {
	for _, id := range []string{"nas1", "nas2"} {
		doc, err := discovery(id, "lab")
		var v struct {
			Components map[string]struct {
				Unique   string `json:"unique_id"`
				Platform string
			}
		}
		if err != nil || json.Unmarshal(doc, &v) != nil || len(v.Components) != 14 || strings.Contains(string(doc), "command_topic") {
			t.Fatal(string(doc), err)
		}
		for k, item := range v.Components {
			if item.Unique != id+"_"+k || item.Platform != "sensor" {
				t.Fatal(item)
			}
		}
	}
}

func TestReconnectPublishesFreshDiscoveryAndExpiresStaleValues(t *testing.T) {
	for _, stale := range []bool{false, true, false} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		p := &publisher{stop: cancel}
		publish(ctx, p, "nas", func() Reading { return Reading{Name: "lab", Stale: stale, Sensors: map[string]any{"cpu": 1}} })
		cancel()
		got := strings.Join(p.messages, ",")
		if stale {
			if !strings.HasPrefix(got, "panasms/nas/availability retained offline") || strings.Contains(got, "/state") {
				t.Fatal(got)
			}
		} else if !strings.HasPrefix(got, "homeassistant/device/nas/config retained,panasms/nas/state,panasms/nas/availability retained online") {
			t.Fatal(got)
		}
	}
}

func TestBrokerTransport(t *testing.T) {
	for _, url := range []string{"http://nas:8080", "tcp://user@nas:1883", "tcp://nas", "ssl://nas:8883/topic"} {
		if _, err := options(broker{url, "u", "p"}, "id"); err == nil {
			t.Error(url)
		}
	}
	for _, url := range []string{"ssl://nas:8883", "tcp://nas:1883"} {
		opts, err := options(broker{url, "u", "p"}, "id")
		if err != nil || !opts.WillEnabled || opts.WillTopic != "panasms/id/availability" || string(opts.WillPayload) != "offline" || !opts.WillRetained {
			t.Fatal("missing offline will", err)
		}
	}
}
