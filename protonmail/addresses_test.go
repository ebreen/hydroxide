package protonmail

import (
	"strings"
	"testing"
)

func TestResolveAddress(t *testing.T) {
	addrs := []*Address{
		{
			ID:      "addr-primary",
			Email:   "primary@example.com",
			Status:  AddressEnabled,
			Receive: 1,
			Send:    AddressSendPrimary,
		},
		{
			ID:      "addr-bot",
			Email:   "Bot.User@Example.COM",
			Status:  AddressEnabled,
			Receive: 1,
			Send:    AddressSendSecondary,
		},
		{
			ID:      "addr-disabled",
			Email:   "disabled@example.com",
			Status:  AddressDisabled,
			Receive: 1,
		},
		{
			ID:      "addr-noreceive",
			Email:   "noreceive@example.com",
			Status:  AddressEnabled,
			Receive: 0,
		},
		{
			ID:      "",
			Email:   "emptyid@example.com",
			Status:  AddressEnabled,
			Receive: 1,
		},
	}

	t.Run("case-insensitive match succeeds with trimmed whitespace", func(t *testing.T) {
		addr, err := ResolveAddress(addrs, "  bot.user@example.com  ")
		if err != nil {
			t.Fatalf("expected resolution to succeed, got error: %v", err)
		}
		if addr.ID != "addr-bot" {
			t.Errorf("expected ID addr-bot, got %q", addr.ID)
		}
	})

	t.Run("fails closed when address is missing", func(t *testing.T) {
		addr, err := ResolveAddress(addrs, "missing@example.com")
		if err == nil {
			t.Fatalf("expected error for missing address, got %+v", addr)
		}
		if !strings.Contains(err.Error(), "not found") {
			t.Errorf("expected 'not found' error, got %v", err)
		}
	})

	t.Run("fails closed when address status is disabled", func(t *testing.T) {
		addr, err := ResolveAddress(addrs, "disabled@example.com")
		if err == nil {
			t.Fatalf("expected error for disabled address, got %+v", addr)
		}
		if !strings.Contains(err.Error(), "disabled") {
			t.Errorf("expected 'disabled' error, got %v", err)
		}
	})

	t.Run("fails closed when address receive is disabled", func(t *testing.T) {
		addr, err := ResolveAddress(addrs, "noreceive@example.com")
		if err == nil {
			t.Fatalf("expected error for receive-disabled address, got %+v", addr)
		}
		if !strings.Contains(err.Error(), "disabled") {
			t.Errorf("expected 'disabled' error, got %v", err)
		}
	})

	t.Run("fails closed when address ID is empty", func(t *testing.T) {
		addr, err := ResolveAddress(addrs, "emptyid@example.com")
		if err == nil {
			t.Fatalf("expected error for empty address ID, got %+v", addr)
		}
	})

	t.Run("fails closed when target email is empty or whitespace", func(t *testing.T) {
		if _, err := ResolveAddress(addrs, "   "); err == nil {
			t.Fatalf("expected error for whitespace-only target email")
		}
	})
}
