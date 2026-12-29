package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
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

func TestValidateWebhookURLAndSSRF(t *testing.T) {
	if _, err := validateWebhookURL("http://hooks.example.com/abc", false); err == nil {
		t.Fatal("expected http:// to be rejected when allowInsecureLocal=false")
	}
	if _, err := validateWebhookURL("https://user:pass@hooks.example.com/abc", false); err == nil {
		t.Fatal("expected embedded credentials to be rejected")
	}
	if _, err := validateWebhookURL("https://hooks.example.com/abc", false); err != nil {
		t.Fatalf("unexpected error for valid https URL: %v", err)
	}
	for _, blocked := range []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"224.0.0.1",
		"::1",
		"fe80::1",
		"fd00::1",
	} {
		if !isBlockedIP(net.ParseIP(blocked)) {
			t.Fatalf("expected IP %s to be blocked", blocked)
		}
	}
	if isBlockedIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("public IP should not be blocked")
	}
}

func TestHMACSignatureAndProviders(t *testing.T) {
	secret := "whsec_test"
	ts := int64(1796227200)
	body := []byte(`{"ok":true}`)
	got := signPayload(secret, ts, body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("1796227200."))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("signature mismatch: got %s want %s", got, want)
	}

	item := deliveryItem{EventID: 1, Severity: "critical", Summary: "rwx mmap", RuleID: "mem_wx", Host: "node-1"}
	for _, tc := range []struct {
		provider string
		chatID   string
		key      string
	}{
		{"generic", "", "summary"},
		{"slack", "", "text"},
		{"discord", "", "content"},
		{"telegram", "12345", "chat_id"},
	} {
		b, err := formatProviderBody(config{Provider: tc.provider, TelegramChatID: tc.chatID}, item)
		if err != nil {
			t.Fatalf("provider %s failed: %v", tc.provider, err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("provider %s invalid JSON: %v", tc.provider, err)
		}
		if _, ok := m[tc.key]; !ok {
			t.Fatalf("provider %s missing expected key %q: %s", tc.provider, tc.key, string(b))
		}
	}
}

func TestDedupAndSeverityFilter(t *testing.T) {
	d := newDedupCache(1 * time.Minute)
	t0 := time.Now()
	if !d.allow("k1", t0) {
		t.Fatal("first key should be allowed")
	}
	if d.allow("k1", t0.Add(10*time.Second)) {
		t.Fatal("duplicate key inside window should be denied")
	}
	if !d.allow("k1", t0.Add(61*time.Second)) {
		t.Fatal("key after expiry should be allowed")
	}
	if severityRank("critical") <= severityRank("high") {
		t.Fatal("invalid severity ordering")
	}
}

func TestEndToEndUnixSocketAndWebhookDelivery(t *testing.T) {
	var received int32
	var gotSig atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig.Store(r.Header.Get("X-Warden-Signature"))
		_, _ = io.ReadAll(r.Body)
		atomic.AddInt32(&received, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	sockPath := filepath.Join(dir, "notifier.sock")
	cfg := config{
		SocketPath:         sockPath,
		HostUID:            uint32(os.Geteuid()),
		Provider:           "generic",
		WebhookURL:         srv.URL,
		SigningSecret:      "whsec_e2e",
		MinSeverity:        severityRank("high"),
		DedupWindow:        30 * time.Second,
		QueueCap:           16,
		HTTPTimeout:        3 * time.Second,
		AllowInsecureLocal: true,
	}
	n, err := newNotifier(cfg)
	if err != nil {
		t.Fatalf("newNotifier failed: %v", err)
	}
	defer n.close()

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	_ = os.Chmod(sockPath, 0o600)

	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			handleConn(conn, n)
		}
	}()

	client, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer client.Close()

	if err := writeFrame(client, &envelope{
		Type:                "hello",
		ProtocolVersion:     protocolVersion,
		PluginID:            pluginID,
		SubscribedEvents:    []string{"on_finding"},
	}); err != nil {
		t.Fatalf("write hello failed: %v", err)
	}
	ack, err := readFrame(client)
	if err != nil || ack.Type != "hello_ack" {
		t.Fatalf("bad hello_ack: %+v err=%v", ack, err)
	}

	// Low severity -> filtered
	_ = writeFrame(client, &envelope{
		Type:    "event",
		EventID: 1,
		Kind:    "on_finding",
		Payload: map[string]any{"severity": "low", "summary": "noise"},
	})
	resp1, _ := readFrame(client)
	if !strings.Contains(resp1.Proposals[0]["entries"].(map[string]any)["webhook_status"].(string), "filtered_severity") {
		t.Fatalf("expected filtered_severity, got %+v", resp1)
	}

	// Critical -> queued & delivered
	_ = writeFrame(client, &envelope{
		Type:    "event",
		EventID: 2,
		Kind:    "on_finding",
		Payload: map[string]any{"severity": "critical", "rule_id": "rwx", "host": "h1", "summary": "mmap rwx"},
	})
	resp2, _ := readFrame(client)
	if resp2.Proposals[0]["entries"].(map[string]any)["webhook_status"] != "queued" {
		t.Fatalf("expected queued, got %+v", resp2)
	}

	// Duplicate critical -> deduplicated
	_ = writeFrame(client, &envelope{
		Type:    "event",
		EventID: 3,
		Kind:    "on_finding",
		Payload: map[string]any{"severity": "critical", "rule_id": "rwx", "host": "h1", "summary": "mmap rwx"},
	})
	resp3, _ := readFrame(client)
	if resp3.Proposals[0]["entries"].(map[string]any)["webhook_status"] != "deduplicated" {
		t.Fatalf("expected deduplicated, got %+v", resp3)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt32(&received) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if atomic.LoadInt32(&received) != 1 {
		t.Fatalf("expected exactly 1 webhook delivery, got %d", atomic.LoadInt32(&received))
	}
	sig, _ := gotSig.Load().(string)
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != 7+64 {
		t.Fatalf("invalid HMAC signature header: %q", sig)
	}
}

func TestSanitizeHTTPErrorRedactsTokens(t *testing.T) {
	secret := "9197549431:SUPER_SECRET_BOT_TOKEN"
	req, _ := http.NewRequest(http.MethodPost, "https://api.telegram.org/bot"+secret+"/sendMessage", nil)
	client := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, io.ErrUnexpectedEOF
		}),
	}
	_, err := client.Do(req)
	sanitized := sanitizeHTTPError(err)
	if strings.Contains(sanitized, secret) {
		t.Fatalf("WRD-D-02: token leaked in sanitized error: %s", sanitized)
	}
	if !strings.Contains(sanitized, "api.telegram.org") {
		t.Fatalf("expected host in sanitized error, got: %s", sanitized)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDedupEvictsOldestInsteadOfBlinding(t *testing.T) {
	d := newDedupCache(10 * time.Minute)
	t0 := time.Now()
	for i := 0; i < maxDedupEntries; i++ {
		if !d.allow("k"+string(rune(i))+itoa(i), t0.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("unexpected deny at %d", i)
		}
	}
	// WRD-D-04: Must evict oldest and still allow new alert when saturated.
	if !d.allow("critical-new", t0.Add(time.Minute)) {
		t.Fatal("WRD-D-04: dedup cache blinded new alert at capacity")
	}
}

func itoa(n int) string {
	return string(bytesItoa(n))
}

func bytesItoa(n int) []byte {
	if n == 0 {
		return []byte{'0'}
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return buf[i:]
}

func TestReadSecretFileHardening(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "secret")
	if err := os.WriteFile(good, []byte("topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	val, err := readSecretFile(good)
	if err != nil || val != "topsecret" {
		t.Fatalf("expected topsecret, got %q err=%v", val, err)
	}
	// World-readable must fail.
	_ = os.Chmod(good, 0o644)
	if _, err := readSecretFile(good); err == nil {
		t.Fatal("expected group/world-readable secret file to be rejected")
	}
	// Symlink must fail.
	link := filepath.Join(dir, "link")
	_ = os.Symlink(good, link)
	if _, err := readSecretFile(link); err == nil {
		t.Fatal("expected symlink secret file to be rejected")
	}
}
