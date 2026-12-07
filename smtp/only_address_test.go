package smtp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/emersion/hydroxide/auth"
	"github.com/emersion/hydroxide/protonmail"
)

type mockSMTPProtonAPI struct {
	mu sync.Mutex

	addresses     []*protonmail.Address
	createdDrafts []*protonmail.Message
	sentIDs       []string
}

func newMockSMTPProtonAPI(t *testing.T) (*mockSMTPProtonAPI, *protonmail.Client) {
	t.Helper()
	api := &mockSMTPProtonAPI{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		defer api.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/users":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code": 1000,
				"User": &protonmail.User{ID: "u1", Name: "testuser"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/addresses":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":      1000,
				"Addresses": api.addresses,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/messages":
			var req struct {
				Message *protonmail.Message
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			msg := req.Message
			msg.ID = "msg-draft-1"
			api.createdDrafts = append(api.createdDrafts, msg)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":    1000,
				"Message": msg,
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/messages/"):
			var req struct {
				Message *protonmail.Message
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":    1000,
				"Message": req.Message,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/keys":
			// External plaintext recipient (no Proton keys)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code": 1000,
				"Keys": []*protonmail.PublicKey{},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/messages/"):
			id := strings.TrimPrefix(r.URL.Path, "/messages/")
			api.sentIDs = append(api.sentIDs, id)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code": 1000,
				"Sent": &protonmail.Message{ID: id},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c := &protonmail.Client{RootURL: srv.URL, AppVersion: "Other", HTTPClient: srv.Client()}
	return api, c
}

func generateTestSMTPKey(t *testing.T, name, email string) (*openpgp.Entity, *protonmail.PrivateKey) {
	t.Helper()
	entity, err := openpgp.NewEntity(name, "", email, nil)
	if err != nil {
		t.Fatalf("NewEntity failed: %v", err)
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatalf("armor.Encode failed: %v", err)
	}
	if err := entity.SerializePrivate(w, nil); err != nil {
		t.Fatalf("SerializePrivate failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("armor close failed: %v", err)
	}
	return entity, &protonmail.PrivateKey{
		ID:         "key-" + email,
		Active:     1,
		PrivateKey: buf.String(),
	}
}

func setupAuthenticatedSession(t *testing.T, onlyAddress string, addrs []*protonmail.Address, keys openpgp.EntityList) (*session, *mockSMTPProtonAPI) {
	t.Helper()
	api, c := newMockSMTPProtonAPI(t)
	api.addresses = addrs

	be := NewWithOnlyAddress(&auth.Manager{}, onlyAddress).(*backend)
	s := &session{be: be}

	if err := s.initSession("testuser", c, keys); err != nil {
		t.Fatalf("initSession failed: %v", err)
	}
	return s, api
}

func TestOnlyAddressInitSessionFailClosed(t *testing.T) {
	addrs := []*protonmail.Address{
		{ID: "addr-primary", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1},
		{ID: "addr-disabled", Email: "disabled@example.com", Status: protonmail.AddressDisabled, Receive: 1},
	}

	for _, tc := range []struct {
		name        string
		onlyAddress string
	}{
		{"missing address", "missing@example.com"},
		{"disabled address", "disabled@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newMockSMTPProtonAPI(t)
			api.addresses = addrs

			be := NewWithOnlyAddress(&auth.Manager{}, tc.onlyAddress).(*backend)
			s := &session{be: be}

			err := s.initSession("testuser", c, nil)
			if err == nil {
				t.Fatal("expected initSession to fail closed, got nil")
			}
			var smtpErr *gosmtp.SMTPError
			if !errors.As(err, &smtpErr) || smtpErr.Code != 535 {
				t.Fatalf("expected 535 *smtp.SMTPError, got %v", err)
			}
			if s.c != nil || s.allowedAddr != nil {
				t.Fatalf("session state must remain unauthenticated on failure")
			}
			if err := s.Mail(tc.onlyAddress, nil); !errors.Is(err, gosmtp.ErrAuthRequired) {
				t.Fatalf("expected ErrAuthRequired after failed initSession, got %v", err)
			}
		})
	}
}

func TestOnlyAddressMailFromEnforcement(t *testing.T) {
	addrs := []*protonmail.Address{
		{ID: "addr-primary", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1, Send: protonmail.AddressSendPrimary},
		{ID: "addr-bot", Email: "bot@example.com", Status: protonmail.AddressEnabled, Receive: 1, Send: protonmail.AddressSendSecondary},
	}

	s, _ := setupAuthenticatedSession(t, "bot@example.com", addrs, nil)

	t.Run("case-insensitive match is allowed", func(t *testing.T) {
		if err := s.Mail("BOT@Example.COM", nil); err != nil {
			t.Fatalf("expected case-insensitive MAIL FROM match to succeed, got: %v", err)
		}
	})

	t.Run("other account address is rejected with 550 SMTPError", func(t *testing.T) {
		err := s.Mail("primary@example.com", nil)
		if err == nil {
			t.Fatal("expected error for non-matching MAIL FROM, got nil")
		}
		var smtpErr *gosmtp.SMTPError
		if !errors.As(err, &smtpErr) {
			t.Fatalf("expected *smtp.SMTPError, got %T: %v", err, err)
		}
		if smtpErr.Code != 550 {
			t.Errorf("expected SMTP code 550, got %d", smtpErr.Code)
		}
		if !strings.Contains(smtpErr.Message, "not allowed") {
			t.Errorf("expected clear rejection message, got %q", smtpErr.Message)
		}
	})

	t.Run("empty MAIL FROM is rejected with 550 SMTPError", func(t *testing.T) {
		err := s.Mail("", nil)
		if err == nil {
			t.Fatal("expected error for empty MAIL FROM, got nil")
		}
		var smtpErr *gosmtp.SMTPError
		if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
			t.Fatalf("expected 550 *smtp.SMTPError, got %v", err)
		}
	})
}

func TestOnlyAddressDataEnforcementAndSend(t *testing.T) {
	primaryEntity, primaryKey := generateTestSMTPKey(t, "Primary", "primary@example.com")
	botEntity, botKey := generateTestSMTPKey(t, "Bot", "bot@example.com")

	addrs := []*protonmail.Address{
		{ID: "addr-primary", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1, Send: protonmail.AddressSendPrimary, Keys: []*protonmail.PrivateKey{primaryKey}},
		{ID: "addr-bot", Email: "bot@example.com", Status: protonmail.AddressEnabled, Receive: 1, Send: protonmail.AddressSendSecondary, Keys: []*protonmail.PrivateKey{botKey}},
	}

	s, api := setupAuthenticatedSession(t, "bot@example.com", addrs, openpgp.EntityList{primaryEntity, botEntity})

	t.Run("rejects mismatched MIME From header even after valid MAIL FROM", func(t *testing.T) {
		s.Reset()
		if err := s.Mail("bot@example.com", nil); err != nil {
			t.Fatalf("Mail failed: %v", err)
		}
		if err := s.Rcpt("dest@example.org", nil); err != nil {
			t.Fatalf("Rcpt failed: %v", err)
		}

		spoofedMsg := "From: primary@example.com\r\n" +
			"To: dest@example.org\r\n" +
			"Subject: Spoofed\r\n" +
			"Message-Id: <spoofed@example.com>\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"\r\n" +
			"Should not send\r\n"

		err := s.Data(strings.NewReader(spoofedMsg))
		if err == nil {
			t.Fatal("expected Data to reject mismatched MIME From header, got nil")
		}
		var smtpErr *gosmtp.SMTPError
		if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
			t.Fatalf("expected 550 *smtp.SMTPError, got %v", err)
		}
		if len(api.createdDrafts) != 0 || len(api.sentIDs) != 0 {
			t.Fatalf("expected zero draft/send API calls, got drafts=%d sent=%d", len(api.createdDrafts), len(api.sentIDs))
		}
	})

	t.Run("sends message when MAIL FROM and MIME From match allowed address case-insensitively", func(t *testing.T) {
		s.Reset()
		if err := s.Mail("BOT@example.com", nil); err != nil {
			t.Fatalf("Mail failed: %v", err)
		}
		if err := s.Rcpt("dest@example.org", nil); err != nil {
			t.Fatalf("Rcpt failed: %v", err)
		}

		validMsg := "From: Bot <Bot@Example.COM>\r\n" +
			"To: dest@example.org\r\n" +
			"Subject: Allowed\r\n" +
			"Message-Id: <allowed@example.com>\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"\r\n" +
			"Hello world\r\n"

		if err := s.Data(strings.NewReader(validMsg)); err != nil {
			t.Fatalf("Data failed: %v", err)
		}
		if len(api.createdDrafts) != 1 {
			t.Fatalf("expected 1 created draft, got %d", len(api.createdDrafts))
		}
		if api.createdDrafts[0].AddressID != "addr-bot" {
			t.Errorf("expected draft AddressID=addr-bot, got %q", api.createdDrafts[0].AddressID)
		}
		if len(api.sentIDs) != 1 || api.sentIDs[0] != "msg-draft-1" {
			t.Errorf("expected sent ID msg-draft-1, got %v", api.sentIDs)
		}
	})
}

func TestOnlyAddressSessionFailClosedWhenUnresolved(t *testing.T) {
	be := NewWithOnlyAddress(&auth.Manager{}, "missing@example.com").(*backend)
	s := &session{be: be}

	// Unauthenticated session must require auth
	if err := s.Mail("missing@example.com", nil); !errors.Is(err, gosmtp.ErrAuthRequired) {
		t.Fatalf("expected ErrAuthRequired, got %v", err)
	}

	// Even if c were somehow set without allowedAddr, Mail and Data must fail closed
	_, c := newMockSMTPProtonAPI(t)
	s.c = c
	err := s.Mail("missing@example.com", nil)
	var smtpErr *gosmtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("expected fail-closed 550 SMTPError from Mail, got %v", err)
	}
	err = s.Data(strings.NewReader("From: missing@example.com\r\nTo: x@example.org\r\n\r\nhi\r\n"))
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("expected fail-closed 550 SMTPError from Data, got %v", err)
	}
}
