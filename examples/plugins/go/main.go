// Hardened stdlib-only Go reference plugin implementing `warden.plugin.v1`.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const (
	protocolVersion = "warden.plugin.v1"
	maxFrameBytes   = 256 * 1024
	pluginID        = "go-triage"
	pluginVersion   = "0.1.0"
	defaultSocket   = "/run/warden-plugins/go-triage.sock"
	ioDeadline      = 5 * time.Second
)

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
	Payload               map[string]any   `json:"payload,omitempty"`
	OK                    bool             `json:"ok,omitempty"`
	Proposals             []map[string]any `json:"proposals,omitempty"`
	Code                  string           `json:"code,omitempty"`
	Message               string           `json:"message,omitempty"`
	Error                 string           `json:"error,omitempty"`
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

func handleConn(conn net.Conn, expectedUID uint32) {
	defer conn.Close()

	if !verifyPeerUID(conn, expectedUID) {
		return
	}

	hello, err := readFrame(conn)
	if err != nil {
		return
	}
	if hello.Type != "hello" || hello.ProtocolVersion != protocolVersion {
		_ = writeFrame(conn, &envelope{
			Type:    "error",
			Code:    "bad_hello",
			Message: "unsupported protocol version",
		})
		return
	}

	reqEvents := hello.SubscribedEvents
	if len(reqEvents) == 0 {
		reqEvents = []string{"on_finding"}
	}
	ack := &envelope{
		Type:                  "hello_ack",
		ProtocolVersion:       protocolVersion,
		PluginID:              hello.PluginID,
		PluginVersion:         pluginVersion,
		RequestedEvents:       reqEvents,
		RequestedCapabilities: []string{"enrich_metadata", "emit_finding"},
	}
	if err := writeFrame(conn, ack); err != nil {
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
			proposals := []map[string]any{
				{
					"action":   "enrich_metadata",
					"event_id": msg.EventID,
					"entries": map[string]string{
						"triaged_by": pluginID,
						"language":   "go",
					},
				},
			}
			if sev, ok := msg.Payload["severity"].(string); ok && sev == "critical" {
				proposals = append(proposals, map[string]any{
					"action":   "emit_finding",
					"rule_id":  "go-critical-escalate",
					"severity": "high",
					"summary":  "Go plugin flagged critical event for priority triage",
					"labels":   map[string]string{"plugin": pluginID},
				})
			}
			_ = writeFrame(conn, &envelope{
				Type:      "response",
				EventID:   msg.EventID,
				OK:        true,
				Proposals: proposals,
			})
		default:
			_ = writeFrame(conn, &envelope{
				Type:    "error",
				Code:    "unknown_msg",
				Message: msg.Type,
			})
		}
	}
}

func main() {
	sockPath := defaultSocket
	if len(os.Args) > 1 {
		sockPath = os.Args[1]
	}
	expectedUID := uint32(os.Geteuid())
	if raw := os.Getenv("WARDEN_HOST_UID"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid WARDEN_HOST_UID: %v\n", err)
			os.Exit(1)
		}
		expectedUID = uint32(parsed)
	}

	// Set umask before Listen() to eliminate any bind()->chmod() race (WRD-P-11).
	syscall.Umask(0o077)
	if info, err := os.Lstat(sockPath); err == nil && info.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(sockPath)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "chmod failed: %v\n", err)
		_ = ln.Close()
		os.Exit(1)
	}

	// Clean SIGTERM/SIGINT shutdown for PluginSupervisor.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = ln.Close()
		_ = os.Remove(sockPath)
		os.Exit(0)
	}()

	fmt.Printf("listening on %s\n", sockPath)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, expectedUID)
	}
}
