// warden-webhook-notifier — production stdlib-only Go plugin for `warden.plugin.v1`.
//
// Delivers filtered, deduplicated security findings asynchronously over HTTPS to:
//   - generic  (JSON + optional HMAC-SHA256 X-Warden-Signature)
//   - slack    (Incoming Webhook JSON)
//   - discord  (Webhook JSON)
//   - telegram (Bot API sendMessage JSON)
//
// Security properties:
//   - Zero external Go dependencies.
//   - `umask(0o077)` before `net.Listen("unix", ...)` + `chmod 0600` + symlink check.
//   - Kernel `SO_PEERCRED` authentication against `WARDEN_HOST_UID`.
//   - Bounded length-prefixed JSON framing (256 KiB cap) + I/O deadlines.
//   - SSRF-safe HTTP client (HTTPS + TLS 1.2+ required, private/metadata IPs
//     blocked at dial time, redirects disabled).
//   - Non-blocking bounded delivery queue so slow webhooks never stall Warden.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	protocolVersion = "warden.plugin.v1"
	pluginID        = "warden-webhook-notifier"
	pluginVersion   = "1.0.0"
	defaultSocket   = "/run/warden-plugins/warden-webhook-notifier.sock"
	maxFrameBytes      = 256 * 1024
	ioDeadline         = 5 * time.Second
	maxDedupEntries    = 4096
	maxConcurrentConns = 16
	maxSecretFileBytes = 8 * 1024
)

type config struct {
	SocketPath         string
	HostUID            uint32
	Provider           string
	WebhookURL         string
	SigningSecret      string
	TelegramChatID     string
	MinSeverity        int
	DedupWindow        time.Duration
	QueueCap           int
	HTTPTimeout        time.Duration
	AllowInsecureLocal bool
}

type envelope struct {
	Type                  string           `json:"type"`
	ProtocolVersion       string           `json:"protocol_version,omitempty"`
	PluginID              string           `json:"plugin_id,omitempty"`
	PluginVersion         string           `json:"plugin_version,omitempty"`
	SubscribedEvents      []string         `json:"subscribed_events,omitempty"`
	RequestedEvents       []string         `json:"requested_events,omitempty"`
	RequestedCapabilities []string         `json:"requested_capabilities,omitempty"`
	Seq                   uint64           `json:"seq,omitempty"`
	EventID               uint64           `json:"event_id,omitempty"`
	Kind                  string           `json:"kind,omitempty"`
	TimestampUnixMS       uint64           `json:"timestamp_unix_ms,omitempty"`
	Payload               map[string]any   `json:"payload,omitempty"`
	OK                    bool             `json:"ok,omitempty"`
	Proposals             []map[string]any `json:"proposals,omitempty"`
	Code                  string           `json:"code,omitempty"`
	Message               string           `json:"message,omitempty"`
	Error                 string           `json:"error,omitempty"`
}

type deliveryItem struct {
	EventID  uint64
	Severity string
	Summary  string
	RuleID   string
	Host     string
	Raw      map[string]any
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	// Block RFC 6598 CGNAT (100.64.0.0/10) and IPv4 broadcast.
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4.Equal(net.IPv4bcast) {
			return true
		}
	}
	return false
}

func validateWebhookURL(raw string, allowInsecureLocal bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid webhook URL")
	}
	if u.User != nil {
		return nil, fmt.Errorf("webhook URL must not contain embedded credentials")
	}
	switch u.Scheme {
	case "https":
		// Always allowed (IPs verified at dial time).
	case "http":
		if !allowInsecureLocal {
			return nil, fmt.Errorf("webhook URL must use https://")
		}
	default:
		return nil, fmt.Errorf("unsupported webhook URL scheme %q", u.Scheme)
	}
	return u, nil
}

func newSafeHTTPClient(timeout time.Duration, allowInsecureLocal bool) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ipAddr := range ips {
				if !allowInsecureLocal && isBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("blocked non-public webhook destination IP %s", ipAddr.IP)
				}
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if derr == nil {
					return conn, nil
				}
				err = derr
			}
			return nil, err
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func signPayload(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func formatProviderBody(cfg config, item deliveryItem) ([]byte, error) {
	text := fmt.Sprintf("[WARDEN %s] %s (event_id=%d", strings.ToUpper(item.Severity), item.Summary, item.EventID)
	if item.Host != "" {
		text += ", host=" + item.Host
	}
	if item.RuleID != "" {
		text += ", rule=" + item.RuleID
	}
	text += ")"

	switch cfg.Provider {
	case "slack":
		return json.Marshal(map[string]any{"text": text})
	case "discord":
		return json.Marshal(map[string]any{"content": text})
	case "telegram":
		if cfg.TelegramChatID == "" {
			return nil, fmt.Errorf("telegram provider requires WARDEN_TELEGRAM_CHAT_ID")
		}
		return json.Marshal(map[string]any{
			"chat_id": cfg.TelegramChatID,
			"text":    text,
		})
	case "generic":
		return json.Marshal(map[string]any{
			"source":    pluginID,
			"event_id":  item.EventID,
			"severity":  item.Severity,
			"summary":   item.Summary,
			"rule_id":   item.RuleID,
			"host":      item.Host,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"payload":   item.Raw,
		})
	default:
		return nil, fmt.Errorf("unsupported provider %q", cfg.Provider)
	}
}

type dedupCache struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[string]time.Time
}

func newDedupCache(window time.Duration) *dedupCache {
	return &dedupCache{
		window:  window,
		entries: make(map[string]time.Time),
	}
}

func (d *dedupCache) allow(key string, now time.Time) bool {
	if d.window <= 0 {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if exp, ok := d.entries[key]; ok && now.Before(exp) {
		return false
	}
	// WRD-D-04: Never fail closed on dedup saturation; prune expired entries first,
	// then evict the oldest (earliest-expiry) entry so genuine alerts still deliver.
	if len(d.entries) >= maxDedupEntries {
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range d.entries {
			if !now.Before(exp) {
				delete(d.entries, k)
				continue
			}
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
			}
		}
		if len(d.entries) >= maxDedupEntries && oldestKey != "" {
			delete(d.entries, oldestKey)
		}
	}
	d.entries[key] = now.Add(d.window)
	return true
}

type notifier struct {
	cfg       config
	client    *http.Client
	dedup     *dedupCache
	queue     chan deliveryItem
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newNotifier(cfg config) (*notifier, error) {
	if _, err := validateWebhookURL(cfg.WebhookURL, cfg.AllowInsecureLocal); err != nil {
		return nil, err
	}
	switch cfg.Provider {
	case "generic", "slack", "discord", "telegram":
	default:
		return nil, fmt.Errorf("unsupported WARDEN_WEBHOOK_PROVIDER %q", cfg.Provider)
	}
	if cfg.Provider == "telegram" && cfg.TelegramChatID == "" {
		return nil, fmt.Errorf("telegram provider requires WARDEN_TELEGRAM_CHAT_ID")
	}
	if cfg.QueueCap <= 0 {
		cfg.QueueCap = 128
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 5 * time.Second
	}
	n := &notifier{
		cfg:    cfg,
		client: newSafeHTTPClient(cfg.HTTPTimeout, cfg.AllowInsecureLocal),
		dedup:  newDedupCache(cfg.DedupWindow),
		queue:  make(chan deliveryItem, cfg.QueueCap),
	}
	n.wg.Add(1)
	go n.worker()
	return n, nil
}

// WRD-D-02: Strip URL path/userinfo/query from *url.Error so bearer tokens in
// Slack, Discord, or Telegram webhook URLs are never written to logs.
func sanitizeHTTPError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := "<redacted>"
		if parsed, perr := url.Parse(uerr.URL); perr == nil && parsed.Host != "" {
			host = parsed.Host
		}
		return fmt.Sprintf("%s %s: %v", uerr.Op, host, uerr.Err)
	}
	return err.Error()
}

func (n *notifier) worker() {
	defer n.wg.Done()
	for item := range n.queue {
		if err := n.send(item); err != nil {
			log.Printf("webhook delivery failed (event_id=%d): %s", item.EventID, sanitizeHTTPError(err))
		}
	}
}

func (n *notifier) send(item deliveryItem) error {
	body, err := formatProviderBody(n.cfg, item)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, n.cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", pluginID+"/"+pluginVersion)
	if n.cfg.SigningSecret != "" {
		ts := time.Now().Unix()
		req.Header.Set("X-Warden-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-Warden-Signature", signPayload(n.cfg.SigningSecret, ts, body))
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	return nil
}

func (n *notifier) close() {
	n.closeOnce.Do(func() {
		close(n.queue)
		n.wg.Wait()
	})
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func (n *notifier) submitEvent(msg *envelope) string {
	sev := strField(msg.Payload, "severity")
	if severityRank(sev) < n.cfg.MinSeverity {
		return "filtered_severity"
	}
	summary := strField(msg.Payload, "summary")
	if summary == "" {
		summary = "security finding"
	}
	ruleID := strField(msg.Payload, "rule_id")
	host := strField(msg.Payload, "host")

	dedupKey := strings.ToLower(sev) + "|" + host + "|" + ruleID + "|" + summary
	if severityRank(sev) < severityRank("critical") {
		if !n.dedup.allow(dedupKey, time.Now()) {
			return "deduplicated"
		}
	} else {
		// WRD-D-04: Track critical keys for normal dedup, never fail-suppress if saturated.
		if !n.dedup.allow(dedupKey, time.Now()) {
			return "deduplicated"
		}
	}
	item := deliveryItem{
		EventID:  msg.EventID,
		Severity: sev,
		Summary:  summary,
		RuleID:   ruleID,
		Host:     host,
		Raw:      msg.Payload,
	}
	select {
	case n.queue <- item:
		return "queued"
	default:
		return "dropped_full"
	}
}

func verifyPeerUID(conn net.Conn, expectedUID uint32) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var allowed bool
	_ = raw.Control(func(fd uintptr) {
		cred, cerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if cerr == nil && cred.Uid == expectedUID {
			allowed = true
		}
	})
	return allowed
}

func readFrame(conn net.Conn) (*envelope, error) {
	_ = conn.SetReadDeadline(time.Now().Add(ioDeadline))
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrameBytes {
		return nil, fmt.Errorf("invalid frame length: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	var msg envelope
	if err := json.Unmarshal(buf, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

func writeFrame(conn net.Conn, msg *envelope) error {
	_ = conn.SetWriteDeadline(time.Now().Add(ioDeadline))
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(body) == 0 || len(body) > maxFrameBytes {
		return fmt.Errorf("frame too large: %d", len(body))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err = conn.Write(body)
	return err
}

func handleConn(conn net.Conn, n *notifier) {
	defer conn.Close()
	if !verifyPeerUID(conn, n.cfg.HostUID) {
		return
	}
	hello, err := readFrame(conn)
	if err != nil || hello.Type != "hello" || hello.ProtocolVersion != protocolVersion {
		_ = writeFrame(conn, &envelope{Type: "error", Code: "bad_hello", Message: "unsupported protocol"})
		return
	}
	reqEvents := hello.SubscribedEvents
	if len(reqEvents) == 0 {
		reqEvents = []string{"on_finding"}
	}
	if err := writeFrame(conn, &envelope{
		Type:                  "hello_ack",
		ProtocolVersion:       protocolVersion,
		PluginID:              hello.PluginID,
		PluginVersion:         pluginVersion,
		RequestedEvents:       reqEvents,
		RequestedCapabilities: []string{"enrich_metadata"},
	}); err != nil {
		return
	}
	for {
		msg, err := readFrame(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return
			}
			return
		}
		switch msg.Type {
		case "ping":
			_ = writeFrame(conn, &envelope{Type: "pong", Seq: msg.Seq})
		case "event":
			status := n.submitEvent(msg)
			_ = writeFrame(conn, &envelope{
				Type:    "response",
				EventID: msg.EventID,
				OK:      true,
				Proposals: []map[string]any{
					{
						"action":   "enrich_metadata",
						"event_id": msg.EventID,
						"entries": map[string]string{
							"webhook_status":   status,
							"webhook_provider": n.cfg.Provider,
						},
					},
				},
			})
		default:
			_ = writeFrame(conn, &envelope{Type: "error", Code: "unknown_msg", Message: msg.Type})
		}
	}
}

// WRD-D-05: Read secret values from 0600 regular non-symlink files (e.g. systemd LoadCredential=).
func readSecretFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("secret file %q must be a regular non-symlink file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret file %q must not be group- or world-accessible (mode %04o)", path, info.Mode().Perm())
	}
	if info.Size() > maxSecretFileBytes {
		return "", fmt.Errorf("secret file %q exceeds %d bytes", path, maxSecretFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func loadConfigFromEnv() (config, error) {
	sock := defaultSocket
	if v := strings.TrimSpace(os.Getenv("WARDEN_PLUGIN_SOCKET")); v != "" {
		sock = v
	}
	hostUID := uint32(os.Geteuid())
	if raw := strings.TrimSpace(os.Getenv("WARDEN_HOST_UID")); raw != "" {
		p, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return config{}, fmt.Errorf("invalid WARDEN_HOST_UID: %w", err)
		}
		hostUID = uint32(p)
	}
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("WARDEN_WEBHOOK_PROVIDER")))
	if provider == "" {
		provider = "generic"
	}
	minSevStr := strings.TrimSpace(os.Getenv("WARDEN_MIN_SEVERITY"))
	if minSevStr == "" {
		minSevStr = "high"
	}
	minSev := severityRank(minSevStr)
	if minSev == 0 {
		return config{}, fmt.Errorf("invalid WARDEN_MIN_SEVERITY %q", minSevStr)
	}
	dedupSecs := 60
	if raw := strings.TrimSpace(os.Getenv("WARDEN_DEDUP_SECS")); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 0 {
			return config{}, fmt.Errorf("invalid WARDEN_DEDUP_SECS %q", raw)
		}
		dedupSecs = p
	}
	webhookURL := os.Getenv("WARDEN_WEBHOOK_URL")
	if urlFile := strings.TrimSpace(os.Getenv("WARDEN_WEBHOOK_URL_FILE")); urlFile != "" {
		val, err := readSecretFile(urlFile)
		if err != nil {
			return config{}, fmt.Errorf("WARDEN_WEBHOOK_URL_FILE: %w", err)
		}
		webhookURL = val
	}
	signingSecret := os.Getenv("WARDEN_WEBHOOK_SECRET")
	if secFile := strings.TrimSpace(os.Getenv("WARDEN_WEBHOOK_SECRET_FILE")); secFile != "" {
		val, err := readSecretFile(secFile)
		if err != nil {
			return config{}, fmt.Errorf("WARDEN_WEBHOOK_SECRET_FILE: %w", err)
		}
		signingSecret = val
	}
	return config{
		SocketPath:         sock,
		HostUID:            hostUID,
		Provider:           provider,
		WebhookURL:         webhookURL,
		SigningSecret:      signingSecret,
		TelegramChatID:     os.Getenv("WARDEN_TELEGRAM_CHAT_ID"),
		MinSeverity:        minSev,
		DedupWindow:        time.Duration(dedupSecs) * time.Second,
		QueueCap:           128,
		HTTPTimeout:        5 * time.Second,
		AllowInsecureLocal: os.Getenv("WARDEN_ALLOW_INSECURE_LOCAL") == "1",
	}, nil
}

// WRD-D-05: Validate socket parent directory is not a symlink or group/world-writable.
func validateSocketParent(sockPath string) error {
	parent := filepathDir(sockPath)
	info, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket parent %q must be a real directory (not a symlink)", parent)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket parent %q must not be group- or world-writable (mode %04o)", parent, info.Mode().Perm())
	}
	return nil
}

func filepathDir(p string) string {
	idx := strings.LastIndexByte(p, '/')
	if idx <= 0 {
		return "/"
	}
	return p[:idx]
}

func main() {
	cfg, err := loadConfigFromEnv()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	if len(os.Args) > 1 {
		cfg.SocketPath = os.Args[1]
	}
	n, err := newNotifier(cfg)
	if err != nil {
		log.Fatalf("notifier init failed: %v", err)
	}
	defer n.close()

	syscall.Umask(0o077)
	if err := validateSocketParent(cfg.SocketPath); err != nil {
		log.Fatalf("socket parent validation failed: %v", err)
	}
	if info, err := os.Lstat(cfg.SocketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			log.Fatalf("refusing symlink at socket path %s", cfg.SocketPath)
		}
		_ = os.Remove(cfg.SocketPath)
	}
	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		log.Fatalf("listen failed: %v", err)
	}
	if err := os.Chmod(cfg.SocketPath, 0o600); err != nil {
		_ = ln.Close()
		log.Fatalf("chmod failed: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = ln.Close()
		_ = os.Remove(cfg.SocketPath)
		n.close()
		os.Exit(0)
	}()

	// WRD-D-05: Bound concurrent connections.
	connSem := make(chan struct{}, maxConcurrentConns)
	log.Printf("%s v%s listening on %s (provider=%s)", pluginID, pluginVersion, cfg.SocketPath, cfg.Provider)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case connSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-connSem }()
				handleConn(c, n)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}
