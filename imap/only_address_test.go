package imap

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/emersion/go-imap"
	imapbackend "github.com/emersion/go-imap/backend"

	"github.com/emersion/hydroxide/events"
	"github.com/emersion/hydroxide/imap/database"
	"github.com/emersion/hydroxide/protonmail"
)

type mockProtonAPI struct {
	mu sync.Mutex

	addresses []*protonmail.Address
	messages  map[string]*protonmail.Message

	countCalls       int
	listAddressIDs   []string
	getMessageCalls  []string
	mutatingCalls    []string
	createdDrafts    []*protonmail.Message
	updatedDrafts    []*protonmail.Message
	returnUnfiltered bool // simulate misbehaving server ignoring AddressID filter
}

func newMockProtonAPI(t *testing.T) (*mockProtonAPI, *httptest.Server, *protonmail.Client) {
	t.Helper()
	api := &mockProtonAPI{
		messages: make(map[string]*protonmail.Message),
	}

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
		case r.Method == http.MethodGet && r.URL.Path == "/labels":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":   1000,
				"Labels": []*protonmail.Label{},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/messages/count":
			api.countCalls++
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code": 1000,
				"Counts": []*protonmail.MessageCount{
					{LabelID: protonmail.LabelInbox, Total: 99, Unread: 50},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/messages":
			addrID := r.URL.Query().Get("AddressID")
			label := r.URL.Query().Get("Label")
			api.listAddressIDs = append(api.listAddressIDs, addrID)

			var out []*protonmail.Message
			for _, msg := range api.messages {
				if label != "" && !hasLabel(msg, label) {
					continue
				}
				if !api.returnUnfiltered && addrID != "" && msg.AddressID != addrID {
					continue
				}
				out = append(out, msg)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":     1000,
				"Total":    len(out),
				"Messages": out,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/messages/"):
			id := strings.TrimPrefix(r.URL.Path, "/messages/")
			api.getMessageCalls = append(api.getMessageCalls, id)
			msg, ok := api.messages[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"Code":  2501,
					"Error": "Message not found",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":    1000,
				"Message": msg,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/messages":
			var req struct {
				Message *protonmail.Message
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			msg := req.Message
			msg.ID = "draft-1"
			msg.LabelIDs = []string{protonmail.LabelDraft}
			api.createdDrafts = append(api.createdDrafts, msg)
			api.messages[msg.ID] = msg
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":    1000,
				"Message": msg,
			})
		case r.Method == http.MethodPut && (r.URL.Path == "/messages/read" ||
			r.URL.Path == "/messages/unread" ||
			r.URL.Path == "/messages/label" ||
			r.URL.Path == "/messages/unlabel" ||
			r.URL.Path == "/messages/delete"):
			api.mutatingCalls = append(api.mutatingCalls, r.URL.Path)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"Code": 1000})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/messages/"):
			var req struct {
				Message *protonmail.Message
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			api.updatedDrafts = append(api.updatedDrafts, req.Message)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":    1000,
				"Message": req.Message,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/events/"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Code":    1000,
				"EventID": "ev-1",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c := &protonmail.Client{RootURL: srv.URL, AppVersion: "Other", HTTPClient: srv.Client()}
	return api, srv, c
}

func generateTestKey(t *testing.T, name, email string) (*openpgp.Entity, *protonmail.PrivateKey) {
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

func TestOnlyAddressLoginFailClosed(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	api, _, c := newMockProtonAPI(t)
	api.addresses = []*protonmail.Address{
		{ID: "addr-1", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1},
		{ID: "addr-2", Email: "disabled@example.com", Status: protonmail.AddressDisabled, Receive: 1},
	}

	t.Run("missing address fails closed", func(t *testing.T) {
		be := NewWithOnlyAddress(nil, events.NewManager(), "missing@example.com").(*backend)
		u, err := getUser(be, "testuser", c, nil)
		if err == nil {
			_ = u.Logout()
			t.Fatal("expected error for missing address, got nil")
		}
		if len(be.users) != 0 {
			t.Errorf("expected no cached users after failed login, got %d", len(be.users))
		}
	})

	t.Run("disabled address fails closed", func(t *testing.T) {
		be := NewWithOnlyAddress(nil, events.NewManager(), "disabled@example.com").(*backend)
		u, err := getUser(be, "testuser", c, nil)
		if err == nil {
			_ = u.Logout()
			t.Fatal("expected error for disabled address, got nil")
		}
		if len(be.users) != 0 {
			t.Errorf("expected no cached users after failed login, got %d", len(be.users))
		}
	})
}

func TestOnlyAddressListCountAndSearch(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	api, _, c := newMockProtonAPI(t)
	api.addresses = []*protonmail.Address{
		{ID: "addr-primary", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1},
		{ID: "addr-bot", Email: "bot@example.com", Status: protonmail.AddressEnabled, Receive: 1},
	}
	// Simulate even a misbehaving server returning messages for multiple AddressIDs
	// to verify client-side defense-in-depth in addition to the AddressID query param.
	api.returnUnfiltered = true
	api.messages["m-bot-1"] = &protonmail.Message{
		ID:          "m-bot-1",
		AddressID:   "addr-bot",
		Subject:     "Allowed Unread",
		Unread:      1,
		Sender:      &protonmail.MessageAddress{Address: "alice@example.org"},
		ToList:      []*protonmail.MessageAddress{{Address: "bot@example.com"}},
		Time:        protonmail.Timestamp(time.Now().Unix()),
		LabelIDs:    []string{protonmail.LabelInbox},
		IsEncrypted: protonmail.MessageUnencrypted,
		Body:        "hello bot",
	}
	api.messages["m-bot-2"] = &protonmail.Message{
		ID:          "m-bot-2",
		AddressID:   "addr-bot",
		Subject:     "Allowed Read",
		Unread:      0,
		Sender:      &protonmail.MessageAddress{Address: "bob@example.org"},
		ToList:      []*protonmail.MessageAddress{{Address: "bot@example.com"}},
		Time:        protonmail.Timestamp(time.Now().Unix()),
		LabelIDs:    []string{protonmail.LabelInbox},
		IsEncrypted: protonmail.MessageUnencrypted,
		Body:        "hello again",
	}
	api.messages["m-other-1"] = &protonmail.Message{
		ID:          "m-other-1",
		AddressID:   "addr-primary",
		Subject:     "Secret Primary Mail",
		Unread:      1,
		Sender:      &protonmail.MessageAddress{Address: "bank@example.org"},
		ToList:      []*protonmail.MessageAddress{{Address: "primary@example.com"}},
		Time:        protonmail.Timestamp(time.Now().Unix()),
		LabelIDs:    []string{protonmail.LabelInbox},
		IsEncrypted: protonmail.MessageUnencrypted,
		Body:        "secret body",
	}

	be := NewWithOnlyAddress(nil, events.NewManager(), "BOT@Example.COM").(*backend)
	u, err := getUser(be, "testuser", c, nil)
	if err != nil {
		t.Fatalf("getUser failed: %v", err)
	}
	defer u.Logout()

	// Must never use account-wide /messages/count
	if api.countCalls != 0 {
		t.Fatalf("expected 0 calls to /messages/count, got %d", api.countCalls)
	}

	inboxIface, err := u.GetMailbox(imap.InboxName)
	if err != nil {
		t.Fatalf("GetMailbox failed: %v", err)
	}

	// Status must return ONLY counts for addr-bot (2 total, 1 unseen), never 99/50 or 3/2
	status, err := inboxIface.Status([]imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if status.Messages != 2 || status.Unseen != 1 {
		t.Fatalf("expected Messages=2 Unseen=1, got Messages=%d Unseen=%d", status.Messages, status.Unseen)
	}

	// Verify AddressID query parameter was passed on ListMessages
	if len(api.listAddressIDs) == 0 || api.listAddressIDs[0] != "addr-bot" {
		t.Fatalf("expected ListMessages to filter by AddressID=addr-bot, got %v", api.listAddressIDs)
	}

	// ListMessages must only yield the 2 allowed messages
	seqSet, _ := imap.ParseSeqSet("1:*")
	ch := make(chan *imap.Message, 10)
	if err := inboxIface.ListMessages(false, seqSet, []imap.FetchItem{imap.FetchEnvelope, imap.FetchUid}, ch); err != nil {
		t.Fatalf("ListMessages failed: %v", err)
	}
	var subjects []string
	for m := range ch {
		subjects = append(subjects, m.Envelope.Subject)
	}
	if len(subjects) != 2 {
		t.Fatalf("expected 2 messages listed, got %d: %v", len(subjects), subjects)
	}
	for _, s := range subjects {
		if s == "Secret Primary Mail" {
			t.Fatalf("leaked message from another AddressID: %q", s)
		}
	}

	// SearchMessages must not find the foreign message
	ids, err := inboxIface.SearchMessages(false, imap.NewSearchCriteria())
	if err != nil {
		t.Fatalf("SearchMessages failed: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 search matches, got %d", len(ids))
	}
}

func TestOnlyAddressEventFiltering(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	api, _, c := newMockProtonAPI(t)
	api.addresses = []*protonmail.Address{
		{ID: "addr-primary", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1},
		{ID: "addr-bot", Email: "bot@example.com", Status: protonmail.AddressEnabled, Receive: 1},
	}

	be := NewWithOnlyAddress(nil, events.NewManager(), "bot@example.com").(*backend)
	u, err := getUser(be, "testuser", c, nil)
	if err != nil {
		t.Fatalf("getUser failed: %v", err)
	}
	defer u.Logout()

	inboxIface, err := u.GetMailbox(imap.InboxName)
	if err != nil {
		t.Fatalf("GetMailbox failed: %v", err)
	}
	// Sync initially empty inbox
	status, err := inboxIface.Status([]imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if status.Messages != 0 || status.Unseen != 0 {
		t.Fatalf("expected empty inbox, got %d/%d", status.Messages, status.Unseen)
	}

	// 1. EventCreate for another AddressID + inflated account-wide MessageCounts must be ignored
	updates := u.handleEvent(&protonmail.Event{
		ID: "ev-other-create",
		Messages: []*protonmail.EventMessage{
			{
				ID:     "m-other",
				Action: protonmail.EventCreate,
				Created: &protonmail.Message{
					ID:        "m-other",
					AddressID: "addr-primary",
					Unread:    1,
					LabelIDs:  []string{protonmail.LabelInbox},
				},
			},
		},
		MessageCounts: []*protonmail.MessageCount{
			{LabelID: protonmail.LabelInbox, Total: 42, Unread: 17},
		},
	})
	if len(updates) != 0 {
		t.Fatalf("expected 0 IMAP updates for foreign EventCreate, got %d", len(updates))
	}
	if _, err := u.db.Message("m-other"); err != database.ErrNotFound {
		t.Fatalf("foreign message must not be stored in local DB, err=%v", err)
	}
	status, _ = inboxIface.Status([]imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
	if status.Messages != 0 || status.Unseen != 0 {
		t.Fatalf("expected counts to remain 0/0 despite account-wide MessageCounts, got %d/%d", status.Messages, status.Unseen)
	}

	// 2. EventUpdate and EventDelete for foreign message must be ignored
	updates = u.handleEvent(&protonmail.Event{
		ID: "ev-other-update-delete",
		Messages: []*protonmail.EventMessage{
			{
				ID:      "m-other",
				Action:  protonmail.EventUpdateFlags,
				Updated: &protonmail.EventMessageUpdate{LabelIDsAdded: []string{protonmail.LabelStarred}, LabelIDsRemoved: []string{}},
			},
			{
				ID:     "m-other",
				Action: protonmail.EventDelete,
			},
		},
	})
	if len(updates) != 0 {
		t.Fatalf("expected 0 IMAP updates for foreign update/delete, got %d", len(updates))
	}

	// 3. EventCreate for allowed AddressID IS added and updates counts
	updates = u.handleEvent(&protonmail.Event{
		ID: "ev-bot-create",
		Messages: []*protonmail.EventMessage{
			{
				ID:     "m-bot",
				Action: protonmail.EventCreate,
				Created: &protonmail.Message{
					ID:        "m-bot",
					AddressID: "addr-bot",
					Unread:    1,
					LabelIDs:  []string{protonmail.LabelInbox},
				},
			},
		},
	})
	if len(updates) != 1 {
		t.Fatalf("expected 1 IMAP update for allowed EventCreate, got %d", len(updates))
	}
	status, _ = inboxIface.Status([]imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
	if status.Messages != 1 || status.Unseen != 1 {
		t.Fatalf("expected counts 1/1 after allowed EventCreate, got %d/%d", status.Messages, status.Unseen)
	}

	// 4. EventUpdate marking allowed message read updates unseen count
	unreadZero := 0
	updates = u.handleEvent(&protonmail.Event{
		ID: "ev-bot-read",
		Messages: []*protonmail.EventMessage{
			{
				ID:      "m-bot",
				Action:  protonmail.EventUpdateFlags,
				Updated: &protonmail.EventMessageUpdate{Unread: &unreadZero},
			},
		},
	})
	if len(updates) != 1 {
		t.Fatalf("expected 1 IMAP update for allowed EventUpdateFlags, got %d", len(updates))
	}
	status, _ = inboxIface.Status([]imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
	if status.Messages != 1 || status.Unseen != 0 {
		t.Fatalf("expected counts 1/0 after read update, got %d/%d", status.Messages, status.Unseen)
	}

	// 5. EventUpdate changing AddressID away from allowedAddressID expunges message
	updates = u.handleEvent(&protonmail.Event{
		ID: "ev-bot-reassigned",
		Messages: []*protonmail.EventMessage{
			{
				ID:      "m-bot",
				Action:  protonmail.EventUpdate,
				Updated: &protonmail.EventMessageUpdate{AddressID: "addr-primary"},
			},
		},
	})
	if len(updates) != 1 {
		t.Fatalf("expected 1 expunge update when AddressID changes away, got %d", len(updates))
	}
	if _, ok := updates[0].(*imapbackend.ExpungeUpdate); !ok {
		t.Fatalf("expected ExpungeUpdate, got %T", updates[0])
	}
	status, _ = inboxIface.Status([]imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
	if status.Messages != 0 || status.Unseen != 0 {
		t.Fatalf("expected counts 0/0 after reassignment expunge, got %d/%d", status.Messages, status.Unseen)
	}
}

func TestOnlyAddressPreventReadAndMutationOfOtherAddress(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	api, _, c := newMockProtonAPI(t)
	api.addresses = []*protonmail.Address{
		{ID: "addr-primary", Email: "primary@example.com", Status: protonmail.AddressEnabled, Receive: 1},
		{ID: "addr-bot", Email: "bot@example.com", Status: protonmail.AddressEnabled, Receive: 1},
	}
	api.messages["m-other"] = &protonmail.Message{
		ID:          "m-other",
		AddressID:   "addr-primary",
		Subject:     "Primary Secret",
		Sender:      &protonmail.MessageAddress{Address: "secret@example.org"},
		LabelIDs:    []string{protonmail.LabelInbox},
		IsEncrypted: protonmail.MessageUnencrypted,
		Body:        "top secret",
	}

	be := NewWithOnlyAddress(nil, events.NewManager(), "bot@example.com").(*backend)
	u, err := getUser(be, "testuser", c, nil)
	if err != nil {
		t.Fatalf("getUser failed: %v", err)
	}
	defer u.Logout()

	inbox := u.getMailbox(imap.InboxName)
	if err := inbox.init(); err != nil {
		t.Fatalf("inbox.init failed: %v", err)
	}

	// Simulate a foreign message somehow existing in local DB and deleted set
	if _, err := u.db.CreateMessage(api.messages["m-other"]); err != nil {
		t.Fatalf("injecting message failed: %v", err)
	}

	// 1. getAllowedMessage must fail closed without calling API
	if _, err := inbox.getAllowedMessage("m-other"); err != errAddressNotAllowed {
		t.Fatalf("expected errAddressNotAllowed from getAllowedMessage, got %v", err)
	}
	if len(api.getMessageCalls) != 0 {
		t.Fatalf("expected 0 GetMessage API calls for disallowed message, got %v", api.getMessageCalls)
	}

	// 2. Even if cached message had allowedAddressID but server returns foreign AddressID, getAllowedMessage rejects it
	api.messages["m-spoofed"] = &protonmail.Message{
		ID:        "m-spoofed",
		AddressID: "addr-primary",
		LabelIDs:  []string{protonmail.LabelInbox},
	}
	if _, err := u.db.CreateMessage(&protonmail.Message{
		ID:        "m-spoofed",
		AddressID: "addr-bot",
		LabelIDs:  []string{protonmail.LabelInbox},
	}); err != nil {
		t.Fatalf("injecting spoofed message failed: %v", err)
	}
	if _, err := inbox.getAllowedMessage("m-spoofed"); err != errAddressNotAllowed {
		t.Fatalf("expected errAddressNotAllowed when API returns foreign AddressID, got %v", err)
	}

	// 3. fetchMessage must hide m-other
	if _, err := inbox.fetchMessage(false, 1, []imap.FetchItem{imap.FetchEnvelope}); err != database.ErrNotFound {
		t.Fatalf("expected ErrNotFound for foreign message fetch, got %v", err)
	}

	// 4. UpdateMessagesFlags, CopyMessages, MoveMessages must fail closed with zero API calls
	seq1, _ := imap.ParseSeqSet("1")
	if err := inbox.UpdateMessagesFlags(false, seq1, imap.AddFlags, []string{imap.SeenFlag}); err != errAddressNotAllowed {
		t.Fatalf("expected errAddressNotAllowed from UpdateMessagesFlags, got %v", err)
	}
	if err := inbox.CopyMessages(false, seq1, "Archive"); err != errAddressNotAllowed {
		t.Fatalf("expected errAddressNotAllowed from CopyMessages, got %v", err)
	}
	if err := inbox.MoveMessages(false, seq1, "Archive"); err != errAddressNotAllowed {
		t.Fatalf("expected errAddressNotAllowed from MoveMessages, got %v", err)
	}

	// 5. Expunge must fail closed if a foreign apiID is in mbox.deleted
	inbox.Lock()
	inbox.deleted["m-other"] = struct{}{}
	inbox.Unlock()
	if err := inbox.Expunge(); err != errAddressNotAllowed {
		t.Fatalf("expected errAddressNotAllowed from Expunge, got %v", err)
	}

	if len(api.mutatingCalls) != 0 {
		t.Fatalf("expected 0 mutating Proton API calls for disallowed message, got %v", api.mutatingCalls)
	}
}

func TestOnlyAddressAppendForcesAllowedAddressID(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	primaryEntity, primaryKey := generateTestKey(t, "Primary", "primary@example.com")
	botEntity, botKey := generateTestKey(t, "Bot", "bot@example.com")

	api, _, c := newMockProtonAPI(t)
	api.addresses = []*protonmail.Address{
		{
			ID:      "addr-primary",
			Email:   "primary@example.com",
			Status:  protonmail.AddressEnabled,
			Receive: 1,
			Send:    protonmail.AddressSendPrimary,
			Keys:    []*protonmail.PrivateKey{primaryKey},
		},
		{
			ID:          "addr-bot",
			Email:       "bot@example.com",
			DisplayName: "Bot",
			Status:      protonmail.AddressEnabled,
			Receive:     1,
			Send:        protonmail.AddressSendSecondary,
			Keys:        []*protonmail.PrivateKey{botKey},
		},
	}

	rawDraft := "From: Primary <primary@example.com>\r\n" +
		"To: rcpt@example.org\r\n" +
		"Subject: Draft Test\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Hello draft body\r\n"

	t.Run("forces allowedAddressID even when From header names another account address", func(t *testing.T) {
		be := NewWithOnlyAddress(nil, events.NewManager(), "bot@example.com").(*backend)
		u, err := getUser(be, "testuser", c, openpgp.EntityList{primaryEntity, botEntity})
		if err != nil {
			t.Fatalf("getUser failed: %v", err)
		}
		defer u.Logout()

		msg, err := createMessage(u.c, u.u, u.privateKeys, u.addrs, u.allowedAddr, strings.NewReader(rawDraft))
		if err != nil {
			t.Fatalf("createMessage failed: %v", err)
		}
		if msg.AddressID != "addr-bot" {
			t.Fatalf("expected forced AddressID=addr-bot, got %q", msg.AddressID)
		}
		if len(api.createdDrafts) != 1 {
			t.Fatalf("expected 1 CreateDraftMessage call, got %d", len(api.createdDrafts))
		}
		if api.createdDrafts[0].AddressID != "addr-bot" {
			t.Errorf("CreateDraftMessage got AddressID=%q, want addr-bot", api.createdDrafts[0].AddressID)
		}
		if api.createdDrafts[0].Sender == nil || api.createdDrafts[0].Sender.Address != "bot@example.com" {
			t.Errorf("CreateDraftMessage got Sender=%+v, want bot@example.com", api.createdDrafts[0].Sender)
		}
	})

	t.Run("fails closed when allowed address key is unavailable", func(t *testing.T) {
		api.mu.Lock()
		api.createdDrafts = nil
		api.mu.Unlock()

		be := NewWithOnlyAddress(nil, events.NewManager(), "bot@example.com").(*backend)
		// Pass only primaryEntity; botEntity is missing!
		u, err := getUser(be, "testuser", c, openpgp.EntityList{primaryEntity})
		if err != nil {
			t.Fatalf("getUser failed: %v", err)
		}
		defer u.Logout()

		_, err = createMessage(u.c, u.u, u.privateKeys, u.addrs, u.allowedAddr, strings.NewReader(rawDraft))
		if err == nil {
			t.Fatal("expected error when allowed address private key is unavailable, got nil")
		}
		if len(api.createdDrafts) != 0 {
			t.Fatalf("expected 0 CreateDraftMessage calls when key missing, got %d", len(api.createdDrafts))
		}
	})
}
