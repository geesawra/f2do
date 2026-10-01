package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"filippo.io/passkey"
)

//go:embed assets/atkinson-hyperlegible-next.ttf
var atkinsonHyperlegibleNext []byte

const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>f2do passkey demo</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@4.6.2/dist/css/bootstrap.min.css" integrity="sha384-xOolHFLEh07PJGoPkLv1IbcEPTNtaed2xpHsD9ESMhqIYd0nLMwNLD69Npy4HI+N" crossorigin="anonymous">
<style>
@font-face {
  font-family: "Atkinson Hyperlegible Next";
  src: url("/fonts/atkinson-hyperlegible-next.ttf") format("truetype");
  font-style: normal;
  font-weight: 100 900;
  font-display: swap;
}
body, code, kbd, pre, samp { font-family: "Atkinson Hyperlegible Next", sans-serif; }
#events { max-height: 12rem; overflow: auto; white-space: pre-wrap; }
</style>
</head>
<body class="bg-light">
<main class="container py-5">
  <div class="row">
    <div class="col-md-8 col-lg-7 mx-auto">
      <header class="mb-4">
        <h1 class="h3 mb-1">f2do</h1>
        <p class="text-muted mb-0">Passkey demo · USB Armory · CTAP 2.1</p>
      </header>
      <section class="card">
        <div class="card-body">
          <p class="text-muted">A tiny passkey relying party talking to the experimental authenticator through a real Linux HID bridge. Create a discoverable credential, then sign in with it.</p>
          <div class="form-group">
            <label for="username">Account</label>
            <input class="form-control" id="username" value="demo@example.com" autocomplete="username">
          </div>
          <div>
            <button id="register" class="btn btn-primary mr-1 mb-1">Create passkey</button>
            <button id="login" class="btn btn-outline-secondary mr-1 mb-1">Sign in</button>
            <button id="logout" class="btn btn-outline-secondary mb-1">Sign out</button>
          </div>
          <div id="status" class="small text-muted mt-3" role="status" aria-live="polite">Ready.</div>
          <div class="mt-4">
            <div class="small text-muted mb-2">Activity</div>
            <pre id="events" class="border bg-light rounded p-3 small text-muted mb-0"></pre>
          </div>
          <div class="small text-muted mt-3">Chromium → hidraw → dummy_hcd → hidg → f2do</div>
        </div>
      </section>
    </div>
  </div>
</main>
<script type="module">
const byID = id => document.getElementById(id)
const buttons = [...document.querySelectorAll("button")]
const status = byID("status")
const events = byID("events")

const note = message => {
  const time = new Date().toLocaleTimeString()
  events.textContent += "[" + time + "] " + message + "\n"
  events.scrollTop = events.scrollHeight
}

const show = (message, error = false) => {
  status.textContent = message
  status.classList.toggle("text-danger", error)
  status.classList.toggle("text-muted", !error)
  note(message)
}

const request = async (url, body) => {
  const response = await fetch(url, { method: "POST", body })
  if (!response.ok) throw new Error(await response.text())
  return response
}

const run = async fn => {
  buttons.forEach(button => button.disabled = true)
  try {
    await fn()
  } catch (error) {
    show(error.message || String(error), true)
  } finally {
    buttons.forEach(button => button.disabled = false)
  }
}

byID("register").onclick = () => run(async () => {
  show("Requesting registration options…")
  const response = await request("/api/register/options", byID("username").value)
  const options = PublicKeyCredential.parseCreationOptionsFromJSON(await response.json())
  show("Waiting for the security key…")
  const credential = await navigator.credentials.create({ publicKey: options })
  await request("/api/register/complete", JSON.stringify(credential))
  show("Passkey registered. Now sign in with it.")
})

byID("login").onclick = () => run(async () => {
  show("Requesting a fresh login challenge…")
  const response = await request("/api/login/options")
  const options = PublicKeyCredential.parseRequestOptionsFromJSON(await response.json())
  show("Waiting for the security key…")
  const credential = await navigator.credentials.get({ publicKey: options })
  const result = await request("/api/login/complete", JSON.stringify(credential))
  const login = await result.json()
  show("Signed in as " + login.username + "; user verified: " + login.userVerified + ".")
})

byID("logout").onclick = () => run(async () => {
  await request("/api/logout")
  show("Signed out. The passkey remains ready for a discoverable login.")
})

addEventListener("unhandledrejection", event => show(String(event.reason), true))
note("Demo relying party loaded.")
</script>
</body>
</html>
`

const sessionCookie = "f2do_demo_session"

type demoUser struct {
	username string
	userID   string
	passkeys []string
}

type demoServer struct {
	rp *passkey.RelyingParty

	mu          sync.RWMutex
	usersByName map[string]*demoUser
	usersByID   map[string]*demoUser
	sessions    map[string]string
	requests    sync.Map
}

func newDemoServer(rpID, origin string) (*demoServer, error) {
	rp, err := passkey.NewRelyingParty(&passkey.Options{
		RPID:   rpID,
		Origin: origin,
	})
	if err != nil {
		return nil, err
	}
	return &demoServer{
		rp:          rp,
		usersByName: make(map[string]*demoUser),
		usersByID:   make(map[string]*demoUser),
		sessions:    make(map[string]string),
	}, nil
}

func (s *demoServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /fonts/atkinson-hyperlegible-next.ttf", s.handleFont)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /api/register/options", s.handleRegisterOptions)
	mux.HandleFunc("POST /api/register/complete", s.handleRegisterComplete)
	mux.HandleFunc("POST /api/login/options", s.handleLoginOptions)
	mux.HandleFunc("POST /api/login/complete", s.handleLoginComplete)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux))
}

func (s *demoServer) handleIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, page)
}

func (s *demoServer) handleFont(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "font/ttf")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(atkinsonHyperlegibleNext)
}

func (s *demoServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

func (s *demoServer) handleRegisterOptions(w http.ResponseWriter, r *http.Request) {
	username, err := readBody(w, r)
	if err != nil {
		http.Error(w, "invalid username", http.StatusBadRequest)
		return
	}
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 128 {
		http.Error(w, "username must contain 1 to 128 characters", http.StatusBadRequest)
		return
	}

	sessionUsername, signedIn := s.sessionUsername(r)
	s.mu.Lock()
	u, exists := s.usersByName[username]
	if exists && (!signedIn || sessionUsername != username) {
		s.mu.Unlock()
		http.Error(w, "username already exists", http.StatusConflict)
		return
	}
	if !exists {
		u = &demoUser{username: username, userID: rand.Text()}
		s.usersByName[username] = u
		s.usersByID[u.userID] = u
	}
	passkeys := append([]string(nil), u.passkeys...)
	s.mu.Unlock()

	s.signIn(w, username)
	options, err := s.rp.NewRegistration(passkey.User{ID: u.userID, Name: username}, passkeys)
	if err != nil {
		log.Printf("create registration options: %v", err)
		http.Error(w, "could not create registration options", http.StatusInternalServerError)
		return
	}
	writeJSONBytes(w, options)
}

func (s *demoServer) handleRegisterComplete(w http.ResponseWriter, r *http.Request) {
	username, ok := s.sessionUsername(r)
	if !ok {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}
	response, err := readBody(w, r)
	if err != nil {
		http.Error(w, "invalid registration response", http.StatusBadRequest)
		return
	}
	record, err := s.rp.Register([]byte(response))
	if err != nil {
		log.Printf("verify registration: %v", err)
		if errors.Is(err, passkey.ErrUserVerificationUnavailable) {
			http.Error(w, "the security key needs a PIN before this passkey can be used", http.StatusBadRequest)
			return
		}
		http.Error(w, "registration failed", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	u := s.usersByName[username]
	if u != nil {
		u.passkeys = append(u.passkeys, record)
	}
	s.mu.Unlock()
	if u == nil {
		http.Error(w, "account disappeared", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *demoServer) handleLoginOptions(w http.ResponseWriter, _ *http.Request) {
	request, options, err := s.rp.NewLogin()
	if err != nil {
		log.Printf("create login options: %v", err)
		http.Error(w, "could not create login options", http.StatusInternalServerError)
		return
	}
	s.requests.Store(passkey.RequestID(request), request)
	writeJSONBytes(w, options)
}

func (s *demoServer) handleLoginComplete(w http.ResponseWriter, r *http.Request) {
	responseJSON, err := readBody(w, r)
	if err != nil {
		http.Error(w, "invalid login response", http.StatusBadRequest)
		return
	}
	response, err := passkey.ParseResponse([]byte(responseJSON))
	if err != nil {
		log.Printf("parse login response: %v", err)
		http.Error(w, "login failed", http.StatusBadRequest)
		return
	}
	request, ok := s.requests.LoadAndDelete(response.RequestID())
	if !ok {
		http.Error(w, "login request is missing or was already used", http.StatusUnauthorized)
		return
	}

	s.mu.RLock()
	u := s.usersByID[response.UnauthenticatedUserID()]
	var passkeys []string
	if u != nil {
		passkeys = append(passkeys, u.passkeys...)
	}
	s.mu.RUnlock()
	if u == nil {
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	result, err := s.rp.Login(response, request.([]byte), passkeys)
	if err != nil {
		log.Printf("verify login: %v", err)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}

	s.signIn(w, u.username)
	writeJSON(w, struct {
		Username     string `json:"username"`
		UserVerified bool   `json:"userVerified"`
		BackedUp     bool   `json:"backedUp"`
	}{
		Username:     u.username,
		UserVerified: result.UserVerified,
		BackedUp:     result.BackedUp,
	})
}

func (s *demoServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, cookie.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *demoServer) signIn(w http.ResponseWriter, username string) {
	token := rand.Text()
	s.mu.Lock()
	s.sessions[token] = username
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *demoServer) sessionUsername(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", false
	}
	s.mu.RLock()
	username, ok := s.sessions[cookie.Value]
	s.mu.RUnlock()
	return username, ok
}

func readBody(w http.ResponseWriter, r *http.Request) (string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	data, err := io.ReadAll(r.Body)
	return string(data), err
}

func writeJSONBytes(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src-elem 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self'; connect-src 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	addr := env("LISTEN_ADDR", ":8080")
	rpID := env("RP_ID", "localhost")
	origin := env("ORIGIN", "http://localhost:8080")

	server, err := newDemoServer(rpID, origin)
	if err != nil {
		log.Fatal(err)
	}
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Printf("f2demo listening on %s for RP %s and origin %s", addr, rpID, origin)
	if err := httpServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(fmt.Errorf("serve demo: %w", err))
	}
}
