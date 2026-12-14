package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type broker struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type Reading struct {
	Name    string
	Stale   bool
	Sensors map[string]any
}

type field struct{ key, name, unit, class string }

var fields = []field{
	{"cpu", "CPU usage", "%", ""},
	{"memory", "Memory usage", "%", ""},
	{"systemFree", "System free space", "B", "data_size"},
	{"storageTotal", "Storage capacity", "B", "data_size"},
	{"storageFree", "Storage free space", "B", "data_size"},
	{"temperature", "CPU temperature", "°C", "temperature"},
	{"diskTemperature", "Maximum disk temperature", "°C", "temperature"},
	{"fan", "Fan speed", "rpm", ""},
	{"received", "Receive rate", "B/s", "data_rate"},
	{"sent", "Transmit rate", "B/s", "data_rate"},
	{"raidDegraded", "Degraded arrays", "", ""},
	{"diskWarnings", "Disk warnings", "", ""},
	{"activeTasks", "Active tasks", "", ""},
	{"coolingProfile", "Cooling profile", "", ""},
}

func discovery(id, name string) ([]byte, error) {
	components := map[string]any{}
	for _, f := range fields {
		sensor := map[string]any{"platform": "sensor", "unique_id": id + "_" + f.key, "name": f.name,
			"value_template": fmt.Sprintf("{{ value_json.get('%s') }}", f.key), "expire_after": 75}
		if f.unit != "" {
			sensor["unit_of_measurement"] = f.unit
			sensor["state_class"] = "measurement"
		}
		if f.class != "" {
			sensor["device_class"] = f.class
		}
		components[f.key] = sensor
	}
	return json.Marshal(map[string]any{
		"device":      map[string]any{"identifiers": []string{id}, "name": "PaNasMs " + name, "manufacturer": "PaNasMs", "model": "NAS"},
		"origin":      map[string]string{"name": "PaNasMs"},
		"state_topic": "panasms/" + id + "/state", "availability_topic": "panasms/" + id + "/availability",
		"components": components,
	})
}

func options(cfg broker, id string) (*mqtt.ClientOptions, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Hostname() == "" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "tcp" && u.Scheme != "ssl") || cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("invalid MQTT settings")
	}
	return mqtt.NewClientOptions().AddBroker(cfg.URL).SetUsername(cfg.Username).SetPassword(cfg.Password).
		SetClientID(id).SetCleanSession(true).SetAutoReconnect(false).SetConnectTimeout(8*time.Second).
		SetKeepAlive(20*time.Second).SetWriteTimeout(8*time.Second).
		SetWill("panasms/"+id+"/availability", "offline", 1, true), nil
}

func wait(ctx context.Context, t mqtt.Token) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(12 * time.Second):
		return false
	case <-t.Done():
		return t.Error() == nil
	}
}

func publish(ctx context.Context, c mqtt.Client, id string, read func() Reading) {
	if !wait(ctx, c.Connect()) {
		c.Disconnect(0)
		return
	}
	defer c.Disconnect(500)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	base := "panasms/" + id
	name := ""
	publish := func(topic string, retain bool, value any) bool { return wait(ctx, c.Publish(topic, 1, retain, value)) }
	for {
		r := read()
		if r.Stale || r.Name == "" {
			if !publish(base+"/availability", true, "offline") {
				return
			}
		} else {
			if r.Name != name {
				doc, err := discovery(id, r.Name)
				if err != nil || !publish("homeassistant/device/"+id+"/config", true, doc) {
					return
				}
				name = r.Name
			}
			raw, err := json.Marshal(r.Sensors)
			if err != nil || !publish(base+"/state", false, raw) || !publish(base+"/availability", true, "online") {
				return
			}
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			c.Publish(base+"/availability", 1, true, "offline").WaitTimeout(time.Second)
			return
		}
	}
}

// MQTT is independent of the optional TLS listener. Systemd provides the
// credential only on hosts that an administrator explicitly enrolled.
func RunMQTT(ctx context.Context, read func() Reading) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(dir, "panasms-mqtt"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var cfg broker
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		log.Print("Invalid MQTT credential")
		return
	}
	machine, err := os.ReadFile("/etc/machine-id")
	if err != nil || len(strings.TrimSpace(string(machine))) != 32 {
		log.Print("Missing NAS identity for MQTT")
		return
	}
	id := "panasms_" + Digest([]byte("panasms-mqtt:" + strings.TrimSpace(string(machine))))[:15]
	opts, err := options(cfg, id)
	if err != nil {
		log.Print("Invalid MQTT settings")
		return
	}
	for ctx.Err() == nil {
		publish(ctx, mqtt.NewClient(opts), id, read)
		if ctx.Err() != nil {
			return
		}
		log.Print("MQTT monitoring disconnected, retrying in 20 seconds")
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
	}
}
