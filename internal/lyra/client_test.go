package lyra

import (
	"context"
	"strings"
	"testing"
)

func TestSendTextWithoutSessionsReturnsNil(t *testing.T) {
	client := New(Options{})
	if devices := client.Devices(); len(devices) != 0 {
		t.Fatalf("devices = %v", devices)
	}
	if err := client.SendText(context.Background(), "hello"); err != nil {
		t.Fatalf("SendText without sessions: %v", err)
	}
}

func TestSendTextValidatesInlineLimit(t *testing.T) {
	client := New(Options{})
	if err := client.SendText(context.Background(), ""); err == nil {
		t.Fatal("accepted empty text")
	}
	if err := client.SendText(context.Background(), string([]byte{0xff})); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
	if err := client.SendText(context.Background(), strings.Repeat("x", maxInlineText+1)); err == nil {
		t.Fatal("accepted text beyond the inline limit")
	}
	if err := client.SendText(context.Background(), strings.Repeat("x", maxInlineText)); err != nil {
		t.Fatalf("rejected text at the inline limit: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.SendText(canceled, "hello"); err == nil {
		t.Fatal("accepted a canceled context")
	}
}

func TestNewClientDefaults(t *testing.T) {
	client := New(Options{})
	if client == nil || client.devices == nil {
		t.Fatal("New did not initialize the client")
	}
	// Callbacks are optional; these must not panic.
	client.logf("test %d", 1)
	client.emitStatus()
	if err := (*Client)(nil).Run(context.Background()); err == nil {
		t.Fatal("nil client Run returned nil")
	}
}
