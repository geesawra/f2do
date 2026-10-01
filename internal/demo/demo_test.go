package demo

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/geesawra/f2do/safe"
	"github.com/veraison/go-cose"
)

func TestDemoRegistrationAndLoginOptions(t *testing.T) {
	handler, err := New("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/register/options", strings.NewReader("demo@example.com"))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("registration options status = %d, body = %q", response.Code, response.Body.String())
	}
	var creation struct {
		RP struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			Name string `json:"name"`
		} `json:"user"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &creation); err != nil {
		t.Fatal(err)
	}
	if creation.RP.ID != "localhost" || creation.User.Name != "demo@example.com" || creation.Challenge == "" {
		t.Fatalf("registration options = %+v", creation)
	}
	if len(response.Result().Cookies()) != 1 || response.Result().Cookies()[0].Name != sessionCookie {
		t.Fatalf("registration cookies = %+v", response.Result().Cookies())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/login/options", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("login options status = %d, body = %q", response.Code, response.Body.String())
	}
	var login struct {
		RPID             string `json:"rpId"`
		Challenge        string `json:"challenge"`
		UserVerification string `json:"userVerification"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if login.RPID != "localhost" || login.Challenge == "" || login.UserVerification != "required" {
		t.Fatalf("login options = %+v", login)
	}
}

type demoTestPasskey struct {
	store      *safe.Memory
	credential safe.Credential
	userID     string
}

func demoPost(handler http.Handler, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func demoJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func prepareDemoRegistration(t *testing.T, handler http.Handler, username string) (demoTestPasskey, *http.Cookie, string) {
	t.Helper()
	options := demoPost(handler, "/api/register/options", username)
	if options.Code != http.StatusOK {
		t.Fatalf("registration options = %d, %q", options.Code, options.Body.String())
	}
	var creation struct {
		Challenge string
		User      struct{ ID string }
	}
	if err := json.Unmarshal(options.Body.Bytes(), &creation); err != nil {
		t.Fatal(err)
	}
	userID, err := base64.RawURLEncoding.DecodeString(creation.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	key := demoTestPasskey{store: safe.NewMemory(), userID: string(userID)}
	key.credential, err = key.store.CreateCredential(safe.CredentialParams{
		RPID: "localhost", UserID: userID, UserName: username,
	})
	if err != nil {
		t.Fatal(err)
	}
	coseKey, err := cose.NewKeyFromPublic(&key.credential.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := coseKey.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	rpIDHash := sha256.Sum256([]byte("localhost"))
	authData := append([]byte{}, rpIDHash[:]...)
	authData = append(authData, 0x45, 0, 0, 0, 0) // UP, UV, and attested credential data.
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(key.credential.ID)))
	authData = append(authData, key.credential.ID...)
	authData = append(authData, encodedKey...)
	clientData := demoJSON(t, map[string]string{
		"type": "webauthn.create", "challenge": creation.Challenge, "origin": "http://localhost:8080",
	})
	return key, options.Result().Cookies()[0], demoJSON(t, map[string]any{
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(clientData)),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"transports":        []string{"usb"},
		},
		"clientExtensionResults": map[string]any{"credProps": map[string]bool{"rk": true}},
	})
}

func registerDemoPasskey(t *testing.T, handler http.Handler, username string) (demoTestPasskey, *http.Cookie) {
	t.Helper()
	key, cookie, payload := prepareDemoRegistration(t, handler, username)
	response := demoPost(handler, "/api/register/complete", payload, cookie)
	if response.Code != http.StatusNoContent {
		t.Fatalf("registration completion = %d, %q", response.Code, response.Body.String())
	}
	return key, cookie
}

func (key demoTestPasskey) assertion(t *testing.T, challenge, userHandle string) string {
	t.Helper()
	clientData := demoJSON(t, map[string]string{
		"type": "webauthn.get", "challenge": challenge, "origin": "http://localhost:8080",
	})
	rpIDHash := sha256.Sum256([]byte("localhost"))
	authData := append([]byte{}, rpIDHash[:]...)
	authData = append(authData, 0x05, 0, 0, 0, 1) // UP and UV, signature counter one.
	clientDataHash := sha256.Sum256([]byte(clientData))
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientDataHash[:]...))
	signature, err := key.store.Sign(key.credential.ID, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	response := map[string]string{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(clientData)),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"signature":         base64.RawURLEncoding.EncodeToString(signature),
	}
	if userHandle != "" {
		response["userHandle"] = base64.RawURLEncoding.EncodeToString([]byte(userHandle))
	}
	return demoJSON(t, map[string]any{
		"rawId": base64.RawURLEncoding.EncodeToString(key.credential.ID), "response": response,
	})
}

func TestDemoEmailSelectsAccountAndRejectsWrongPasskey(t *testing.T) {
	server, err := newDemoServer("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	handler := server.handler()
	alice, _ := registerDemoPasskey(t, handler, "alice@example.com")
	bob, bobSession := registerDemoPasskey(t, handler, "bob@example.com")
	for _, tc := range []struct {
		name       string
		username   string
		key        demoTestPasskey
		userHandle string
		want       int
	}{
		{"alice despite bob session", "alice@example.com", alice, "", http.StatusOK},
		{"bob", "bob@example.com", bob, "", http.StatusOK},
		{"wrong account key", "alice@example.com", bob, alice.userID, http.StatusUnauthorized},
		{"target ignores response handle", "alice@example.com", alice, bob.userID, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := demoPost(handler, "/api/login/options", "  "+tc.username+"  ", bobSession)
			if options.Code != http.StatusOK {
				t.Fatalf("login options = %d, %q", options.Code, options.Body.String())
			}
			var login struct {
				Challenge        string
				AllowCredentials []struct{ ID string }
			}
			if err := json.Unmarshal(options.Body.Bytes(), &login); err != nil {
				t.Fatal(err)
			}
			selectedKey := alice
			if tc.username == "bob@example.com" {
				selectedKey = bob
			}
			if len(login.AllowCredentials) != 1 || login.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(selectedKey.credential.ID) {
				t.Fatalf("allowCredentials = %+v for %q", login.AllowCredentials, tc.username)
			}
			assertion := tc.key.assertion(t, login.Challenge, tc.userHandle)
			response := demoPost(handler, "/api/login/complete", assertion, bobSession)
			if response.Code != tc.want {
				t.Fatalf("login completion = %d, %q; want %d", response.Code, response.Body.String(), tc.want)
			}
			if tc.want == http.StatusOK {
				var result struct {
					Username     string
					UserVerified bool
				}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if result.Username != tc.username || !result.UserVerified {
					t.Fatalf("signed-in account = %+v, want %q", result, tc.username)
				}
			} else if len(response.Result().Cookies()) != 0 {
				t.Fatal("wrong-account assertion created a session")
			}
			replay := demoPost(handler, "/api/login/complete", assertion)
			if replay.Code != http.StatusUnauthorized {
				t.Fatalf("replayed login status = %d", replay.Code)
			}
		})
	}
}

func TestDemoEmptyAccountRemainsDiscoverable(t *testing.T) {
	server, err := newDemoServer("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	handler := server.handler()
	key, _ := registerDemoPasskey(t, handler, "discoverable@example.com")
	options := demoPost(handler, "/api/login/options", "   ")
	var login struct {
		Challenge        string
		AllowCredentials []any
	}
	if options.Code != http.StatusOK {
		t.Fatalf("discoverable options = %d, %q", options.Code, options.Body.String())
	}
	if err := json.Unmarshal(options.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if len(login.AllowCredentials) != 0 {
		t.Fatalf("discoverable allowCredentials = %v", login.AllowCredentials)
	}
	response := demoPost(handler, "/api/login/complete", key.assertion(t, login.Challenge, key.userID))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"username":"discoverable@example.com"`) {
		t.Fatalf("discoverable login = %d, %q", response.Code, response.Body.String())
	}
}

func TestDemoUnknownOrUnregisteredAccountHasNoLoginOptions(t *testing.T) {
	server, err := newDemoServer("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	handler := server.handler()
	if response := demoPost(handler, "/api/register/options", "unfinished@example.com"); response.Code != http.StatusOK {
		t.Fatal(response.Body.String())
	}
	for _, username := range []string{"unknown@example.com", "unfinished@example.com"} {
		response := demoPost(handler, "/api/login/options", username)
		if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "no passkey is registered for this account") {
			t.Errorf("login for %q = %d, %q", username, response.Code, response.Body.String())
		}
	}
	server.requests.Range(func(_, _ any) bool {
		t.Error("unregistered account created a login challenge")
		return true
	})
}

func TestDemoPageAndSessionRequirement(t *testing.T) {
	handler, err := New("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("index status = %d", response.Code)
	}
	data, err := io.ReadAll(response.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Create passkey") || !strings.Contains(string(data), "navigator.credentials.get") {
		t.Fatal("index page is missing the registration or login controls")
	}

	request = httptest.NewRequest(http.MethodPost, "/api/register/complete", strings.NewReader("{}"))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("registration completion status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}
