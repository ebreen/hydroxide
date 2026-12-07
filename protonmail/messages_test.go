package protonmail

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestListMessagesAddressIDFilter(t *testing.T) {
	t.Run("encodes AddressID when non-empty", func(t *testing.T) {
		var gotPath string
		var gotAddressID string
		var hasAddressID bool
		var gotLabel string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			q := r.URL.Query()
			_, hasAddressID = q["AddressID"]
			gotAddressID = q.Get("AddressID")
			gotLabel = q.Get("Label")

			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":     1000,
				"Total":    1,
				"Messages": []*Message{{ID: "m1", AddressID: "addr-123"}},
			})
		}))
		defer srv.Close()

		c := &Client{RootURL: srv.URL, AppVersion: "Other", HTTPClient: srv.Client()}
		total, msgs, err := c.ListMessages(&MessageFilter{
			Label:     LabelInbox,
			AddressID: "addr-123",
		})
		if err != nil {
			t.Fatalf("ListMessages failed: %v", err)
		}
		if gotPath != "/messages" {
			t.Errorf("expected path /messages, got %q", gotPath)
		}
		if !hasAddressID || gotAddressID != "addr-123" {
			t.Errorf("expected AddressID=addr-123 query param, got present=%v value=%q", hasAddressID, gotAddressID)
		}
		if gotLabel != LabelInbox {
			t.Errorf("expected Label=%q, got %q", LabelInbox, gotLabel)
		}
		if total != 1 || len(msgs) != 1 || msgs[0].ID != "m1" {
			t.Errorf("unexpected response: total=%d msgs=%+v", total, msgs)
		}
	})

	t.Run("omits AddressID when empty", func(t *testing.T) {
		var hasAddressID bool

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, hasAddressID = r.URL.Query()["AddressID"]
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":     1000,
				"Total":    0,
				"Messages": []*Message{},
			})
		}))
		defer srv.Close()

		c := &Client{RootURL: srv.URL, AppVersion: "Other", HTTPClient: srv.Client()}
		if _, _, err := c.ListMessages(&MessageFilter{Label: LabelInbox}); err != nil {
			t.Fatalf("ListMessages failed: %v", err)
		}
		if hasAddressID {
			t.Errorf("expected AddressID query param to be omitted when empty")
		}
	})

	t.Run("handles nil filter safely", func(t *testing.T) {
		var hasAddressID bool

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, hasAddressID = r.URL.Query()["AddressID"]
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":     1000,
				"Total":    0,
				"Messages": []*Message{},
			})
		}))
		defer srv.Close()

		c := &Client{RootURL: srv.URL, AppVersion: "Other", HTTPClient: srv.Client()}
		if _, _, err := c.ListMessages(nil); err != nil {
			t.Fatalf("ListMessages(nil) failed: %v", err)
		}
		if hasAddressID {
			t.Errorf("expected AddressID query param to be omitted for nil filter")
		}
	})
}
