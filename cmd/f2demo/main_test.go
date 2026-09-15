package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDemoRegistrationAndLoginOptions(t *testing.T) {
	server, err := newDemoServer("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	handler := server.handler()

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

func TestDemoPageAndSessionRequirement(t *testing.T) {
	server, err := newDemoServer("localhost", "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	handler := server.handler()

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
