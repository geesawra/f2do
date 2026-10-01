package demo

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDurableAccountSurvivesRestartAndLoginIsVolatile(t *testing.T) {
	var saved []byte
	writes := 0
	options := Options{
		Load: func() ([]byte, error) { return bytes.Clone(saved), nil },
		Save: func(data []byte) error {
			saved = bytes.Clone(data)
			writes++
			return nil
		},
	}
	handler, err := NewWithOptions("localhost", "http://localhost:8080", options)
	if err != nil {
		t.Fatal(err)
	}
	key, oldSession := registerDemoPasskey(t, handler, "durable@example.com")
	if writes != 2 {
		t.Fatalf("account creation and completed registration saved %d times, want 2", writes)
	}
	oldChallenge := demoPost(handler, "/api/login/options", "durable@example.com")
	var old struct{ Challenge string }
	if err := json.Unmarshal(oldChallenge.Body.Bytes(), &old); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithOptions("localhost", "http://localhost:8080", options)
	if err != nil {
		t.Fatal(err)
	}
	if response := demoPost(restarted, "/api/register/options", "durable@example.com", oldSession); response.Code != http.StatusConflict {
		t.Fatalf("session survived restart: %d, %q", response.Code, response.Body.String())
	}
	if response := demoPost(restarted, "/api/login/complete", key.assertion(t, old.Challenge, "")); response.Code != http.StatusUnauthorized {
		t.Fatalf("login challenge survived restart: %d, %q", response.Code, response.Body.String())
	}
	for _, username := range []string{"durable@example.com", ""} {
		challenge := demoPost(restarted, "/api/login/options", username)
		var login struct{ Challenge string }
		if err := json.Unmarshal(challenge.Body.Bytes(), &login); err != nil {
			t.Fatal(err)
		}
		response := demoPost(restarted, "/api/login/complete", key.assertion(t, login.Challenge, key.userID))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"username":"durable@example.com"`) {
			t.Fatalf("restarted login = %d, %q", response.Code, response.Body.String())
		}
	}
	if response := demoPost(restarted, "/api/logout", "", oldSession); response.Code != http.StatusNoContent {
		t.Fatal(response.Body.String())
	}
	if writes != 2 {
		t.Errorf("login/session/challenge operations performed %d additional saves", writes-2)
	}
	if bytes.Contains(saved, []byte("sessions")) || bytes.Contains(saved, []byte("challenge")) {
		t.Fatal("saved state contains sessions or challenges")
	}
}

func TestFailedSaveDoesNotPublishPasskeyAndCanRetry(t *testing.T) {
	var saved []byte
	fail := false
	writes := 0
	options := Options{
		Load: func() ([]byte, error) { return bytes.Clone(saved), nil },
		Save: func(data []byte) error {
			writes++
			if fail {
				return errors.New("storage unavailable")
			}
			saved = bytes.Clone(data)
			return nil
		},
	}
	handler, err := NewWithOptions("localhost", "http://localhost:8080", options)
	if err != nil {
		t.Fatal(err)
	}
	key, cookie, payload := prepareDemoRegistration(t, handler, "retry@example.com")
	before := bytes.Clone(saved)
	fail = true
	response := demoPost(handler, "/api/register/complete", payload, cookie)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("failed storage reported registration success: %d, %q", response.Code, response.Body.String())
	}
	if !bytes.Equal(saved, before) {
		t.Fatal("failed save changed durable state")
	}
	if response := demoPost(handler, "/api/login/options", "retry@example.com"); response.Code != http.StatusNotFound {
		t.Fatalf("failed save published passkey: %d, %q", response.Code, response.Body.String())
	}
	fail = false
	response = demoPost(handler, "/api/register/complete", payload, cookie)
	if response.Code != http.StatusNoContent {
		t.Fatalf("registration retry = %d, %q", response.Code, response.Body.String())
	}
	count := writes
	if response := demoPost(handler, "/api/register/complete", payload, cookie); response.Code != http.StatusNoContent || writes != count {
		t.Fatalf("completed registration replay created another durable passkey: %d, %d writes", response.Code, writes)
	}
	restarted, err := NewWithOptions("localhost", "http://localhost:8080", options)
	if err != nil {
		t.Fatal(err)
	}
	challenge := demoPost(restarted, "/api/login/options", "retry@example.com")
	var login struct{ Challenge string }
	if err := json.Unmarshal(challenge.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if response := demoPost(restarted, "/api/login/complete", key.assertion(t, login.Challenge, "")); response.Code != http.StatusOK {
		t.Fatalf("retried durable passkey login = %d, %q", response.Code, response.Body.String())
	}
}

func TestPendingAccountRetainsUserIDAcrossRestart(t *testing.T) {
	var saved []byte
	options := Options{
		Load: func() ([]byte, error) { return bytes.Clone(saved), nil },
		Save: func(data []byte) error { saved = bytes.Clone(data); return nil },
	}
	handler, err := NewWithOptions("localhost", "http://localhost:8080", options)
	if err != nil {
		t.Fatal(err)
	}
	initial := demoPost(handler, "/api/register/options", "pending@example.com")
	var before, after struct{ User struct{ ID string } }
	if err := json.Unmarshal(initial.Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithOptions("localhost", "http://localhost:8080", options)
	if err != nil {
		t.Fatal(err)
	}
	resumed := demoPost(restarted, "/api/register/options", "pending@example.com")
	if resumed.Code != http.StatusOK {
		t.Fatalf("pending registration could not resume: %d, %q", resumed.Code, resumed.Body.String())
	}
	if err := json.Unmarshal(resumed.Body.Bytes(), &after); err != nil {
		t.Fatal(err)
	}
	if before.User.ID == "" || before.User.ID != after.User.ID {
		t.Fatalf("pending user ID changed across reboot: %q -> %q", before.User.ID, after.User.ID)
	}
}

func TestFailedNewAccountSaveHasNoSideEffects(t *testing.T) {
	handler, err := NewWithOptions("localhost", "http://localhost:8080", Options{
		Load: func() ([]byte, error) { return nil, nil },
		Save: func([]byte) error { return errors.New("storage unavailable") },
	})
	if err != nil {
		t.Fatal(err)
	}
	response := demoPost(handler, "/api/register/options", "unsaved@example.com")
	if response.Code != http.StatusInternalServerError || len(response.Result().Cookies()) != 0 {
		t.Fatalf("failed account save returned registration options/session: %d, %q", response.Code, response.Body.String())
	}
	if response := demoPost(handler, "/api/login/options", "unsaved@example.com"); response.Code != http.StatusNotFound {
		t.Fatalf("failed account save published user: %d, %q", response.Code, response.Body.String())
	}
}

func TestInvalidDurableStateFailsStartup(t *testing.T) {
	valid := accountState{Version: accountStateVersion, RPID: "localhost", Accounts: []savedAccount{
		{Username: "valid@example.com", UserID: "valid-user"},
	}}
	for _, tc := range []struct{ name, data string }{
		{"malformed", "{"},
		{"wrong version", `{"version":2,"rpId":"localhost","accounts":[]}`},
		{"wrong RP", `{"version":1,"rpId":"f2do.local","accounts":[]}`},
		{"trailing JSON", demoJSON(t, valid) + "{}"},
		{"unknown field", `{"version":1,"rpId":"localhost","accounts":[],"sessions":{}}`},
		{"empty account", `{"version":1,"rpId":"localhost","accounts":[{"username":"","userId":"u","passkeys":[]}]}`},
		{"empty user ID", `{"version":1,"rpId":"localhost","accounts":[{"username":"a","userId":"","passkeys":[]}]}`},
		{"bad record", `{"version":1,"rpId":"localhost","accounts":[{"username":"a","userId":"u","passkeys":["invalid"]}]}`},
		{"duplicate names", demoJSON(t, accountState{Version: 1, RPID: "localhost", Accounts: []savedAccount{
			{Username: "a", UserID: "u1"}, {Username: "a", UserID: "u2"},
		}})},
		{"duplicate IDs", demoJSON(t, accountState{Version: 1, RPID: "localhost", Accounts: []savedAccount{
			{Username: "a", UserID: "u"}, {Username: "b", UserID: "u"},
		}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, err := NewWithOptions("localhost", "http://localhost:8080", Options{
				Load: func() ([]byte, error) { return []byte(tc.data), nil },
				Save: func([]byte) error { t.Fatal("startup saved invalid state"); return nil },
			})
			if err == nil || handler != nil {
				t.Fatalf("invalid account state accepted: %v", err)
			}
		})
	}
	storageError := errors.New("card unavailable")
	if _, err := NewWithOptions("localhost", "http://localhost:8080", Options{
		Load: func() ([]byte, error) { return nil, storageError }, Save: func([]byte) error { return nil },
	}); !errors.Is(err, storageError) {
		t.Fatalf("load error = %v", err)
	}
	for _, options := range []Options{{Load: func() ([]byte, error) { return nil, nil }}, {Save: func([]byte) error { return nil }}} {
		if _, err := NewWithOptions("localhost", "http://localhost:8080", options); err == nil {
			t.Fatal("unpaired persistence callbacks accepted")
		}
	}
}

func TestDemoAssetsAreServedOffline(t *testing.T) {
	handler, err := New("f2do.local", "https://f2do.local")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, contentType, content string }{
		{"/", "text/html; charset=utf-8", `href="/assets/bootstrap.min.css"`},
		{"/assets/bootstrap.min.css", "text/css; charset=utf-8", "Bootstrap v4.6.2"},
		{"/fonts/atkinson-hyperlegible-next.ttf", "font/ttf", ""},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != tc.contentType || response.Body.Len() == 0 || !strings.Contains(response.Body.String(), tc.content) {
			t.Errorf("offline asset %q = %d, %q, %d bytes", tc.path, response.Code, response.Header().Get("Content-Type"), response.Body.Len())
		}
		if strings.Contains(response.Header().Get("Content-Security-Policy"), "cdn.jsdelivr.net") {
			t.Fatal("offline demo CSP permits CDN styles")
		}
	}
	if strings.Contains(page, "cdn.jsdelivr.net") || !strings.Contains(page, `href="/logs"`) || !strings.Contains(page, "window.isSecureContext") {
		t.Fatal("firmware demo lacks offline stylesheet, logs link, or secure-context help")
	}
}
