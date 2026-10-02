// Package demo serves the WebAuthn relying-party demonstration.
package demo

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"

	"filippo.io/passkey"
)

//go:embed assets/atkinson-hyperlegible-next.ttf
var atkinsonHyperlegibleNext []byte

//go:embed assets/bootstrap.min.css
var bootstrapCSS []byte

const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>f2do passkey demo</title>
<link rel="stylesheet" href="/assets/bootstrap.min.css">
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
          <p class="text-muted">A tiny passkey relying party using your browser to talk to the experimental authenticator over USB. Create discoverable credentials for multiple accounts, then leave Account empty to choose one at sign-in.</p>
          <div class="form-group">
            <label for="username">Account</label>
            <input class="form-control" id="username" value="demo@example.com" autocomplete="username">
            <small class="form-text text-muted">Enter an account to sign in with its passkey. Leave empty to choose a passkey account.</small>
          </div>
          <div>
            <button id="register" class="btn btn-primary mr-1 mb-1">Create passkey</button>
            <button id="login" class="btn btn-outline-secondary mr-1 mb-1">Sign in</button>
            <button id="logout" class="btn btn-outline-secondary mb-1">Sign out</button>
            {{RESET_BUTTON}}
          </div>
          <div id="status" class="small text-muted mt-3" role="status" aria-live="polite">Ready.</div>
          <div class="mt-4">
            <div class="small text-muted mb-2">Activity</div>
            <pre id="events" class="border bg-light rounded p-3 small text-muted mb-0"></pre>
          </div>
          <div class="small text-muted mt-3">Browser → WebAuthn → USB HID → f2do</div>
          <a class="small" href="/logs" target="_blank" rel="noopener">Live logs</a>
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

const requireSecureContext = () => {
  if (!window.isSecureContext) {
    throw new Error("Passkeys require a secure page. Open https://f2do.local, or use the localhost demo.")
  }
}

byID("register").onclick = () => run(async () => {
  requireSecureContext()
  show("Requesting registration options…")
  const response = await request("/api/register/options", byID("username").value)
  const options = PublicKeyCredential.parseCreationOptionsFromJSON(await response.json())
  show("Waiting for the security key…")
  const credential = await navigator.credentials.create({ publicKey: options })
  await request("/api/register/complete", JSON.stringify(credential))
  show("Passkey registered. Now sign in with it.")
})

byID("login").onclick = () => run(async () => {
  requireSecureContext()
  const username = byID("username").value.trim()
  show("Requesting a fresh login challenge…")
  const response = await request("/api/login/options", username)
  const options = PublicKeyCredential.parseRequestOptionsFromJSON(await response.json())
  show(username ? "Waiting for the security key for " + username + "…" : "Choose a passkey account on the security key…")
  const credential = await navigator.credentials.get({ publicKey: options })
  const result = await request("/api/login/complete", JSON.stringify(credential))
  const login = await result.json()
  show("Signed in as " + login.username + "; user verified: " + login.userVerified + ".")
})

byID("logout").onclick = () => run(async () => {
  await request("/api/logout")
  show("Signed out. The passkey remains ready for a discoverable login.")
})

if (byID("reset")) byID("reset").onclick = () => run(async () => {
  if (!confirm("Reset the authenticator and demo? This permanently clears the authenticator PIN and credentials, all demo accounts and passkeys, sessions, and pending logins.")) return
  status.textContent = "Resetting the authenticator and demo…"
  status.classList.remove("text-danger")
  status.classList.add("text-muted")
  await request("/api/authenticator/reset")
  byID("username").value = ""
  events.textContent = ""
  show("Reset complete. The authenticator and demo accounts are clear.")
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

type demoLoginRequest struct {
	request []byte
	userID  string
}

type demoServer struct {
	rp   *passkey.RelyingParty
	rpID string
	save func([]byte) error

	mu                 sync.RWMutex
	usersByName        map[string]*demoUser
	usersByID          map[string]*demoUser
	sessions           map[string]string
	requests           sync.Map
	resetAuthenticator func() error
}

// New creates a relying-party HTTP handler for rpID and origin. Accounts,
// sessions, and login challenges are held in memory for the handler's lifetime.
func New(rpID, origin string) (http.Handler, error) {
	return NewWithOptions(rpID, origin, Options{})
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
		rpID:        rpID,
		usersByName: make(map[string]*demoUser),
		usersByID:   make(map[string]*demoUser),
		sessions:    make(map[string]string),
	}, nil
}

func (s *demoServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /fonts/atkinson-hyperlegible-next.ttf", s.handleFont)
	mux.HandleFunc("GET /assets/bootstrap.min.css", s.handleCSS)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /api/register/options", s.handleRegisterOptions)
	mux.HandleFunc("POST /api/register/complete", s.handleRegisterComplete)
	mux.HandleFunc("POST /api/login/options", s.handleLoginOptions)
	mux.HandleFunc("POST /api/login/complete", s.handleLoginComplete)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	if s.resetAuthenticator != nil {
		mux.HandleFunc("POST /api/authenticator/reset", s.handleAuthenticatorReset)
	}
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux))
}

func (s *demoServer) handleIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	resetButton := ""
	if s.resetAuthenticator != nil {
		resetButton = `<button id="reset" class="btn btn-outline-danger mb-1">Reset authenticator and demo</button>`
	}
	_, _ = io.WriteString(w, strings.Replace(page, "{{RESET_BUTTON}}", resetButton, 1))
}

func (s *demoServer) handleFont(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "font/ttf")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(atkinsonHyperlegibleNext)
}

func (s *demoServer) handleCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(bootstrapCSS)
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
	if exists && len(u.passkeys) != 0 && (!signedIn || sessionUsername != username) {
		s.mu.Unlock()
		http.Error(w, "username already exists", http.StatusConflict)
		return
	}
	if !exists {
		u = &demoUser{username: username, userID: rand.Text()}
	}
	options, err := s.rp.NewRegistration(passkey.User{ID: u.userID, Name: username}, u.passkeys)
	if err != nil {
		s.mu.Unlock()
		log.Printf("create registration options: %v", err)
		http.Error(w, "could not create registration options", http.StatusInternalServerError)
		return
	}
	if !exists {
		// Save the user ID before the authenticator can create its credential.
		if err := s.saveUser(u); err != nil {
			s.mu.Unlock()
			log.Printf("save new account: %v", err)
			http.Error(w, "could not save account; retry registration", http.StatusInternalServerError)
			return
		}
		s.usersByName[username] = u
		s.usersByID[u.userID] = u
	}
	s.mu.Unlock()
	s.signIn(w, username)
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
	if u == nil {
		s.mu.Unlock()
		http.Error(w, "account disappeared", http.StatusConflict)
		return
	}
	if !slices.Contains(u.passkeys, record) {
		next := &demoUser{
			username: u.username,
			userID:   u.userID,
			passkeys: append(append([]string(nil), u.passkeys...), record),
		}
		if err := s.saveUser(next); err != nil {
			s.mu.Unlock()
			log.Printf("save registered passkey: %v", err)
			http.Error(w, "could not save passkey; retry registration", http.StatusInternalServerError)
			return
		}
		s.usersByName[username] = next
		s.usersByID[next.userID] = next
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *demoServer) handleLoginOptions(w http.ResponseWriter, r *http.Request) {
	username, err := readBody(w, r)
	if err != nil {
		http.Error(w, "invalid username", http.StatusBadRequest)
		return
	}
	username = strings.TrimSpace(username)
	if len(username) > 128 {
		http.Error(w, "username must contain at most 128 characters", http.StatusBadRequest)
		return
	}
	var loginOptions *passkey.LoginOptions
	var userID string
	if username != "" {
		s.mu.RLock()
		u := s.usersByName[username]
		var passkeys []string
		if u != nil {
			userID = u.userID
			passkeys = append(passkeys, u.passkeys...)
		}
		s.mu.RUnlock()
		if len(passkeys) == 0 {
			http.Error(w, "no passkey is registered for this account", http.StatusNotFound)
			return
		}
		loginOptions = &passkey.LoginOptions{AllowCredentials: passkeys}
	}
	request, options, err := s.rp.NewLoginWithOptions(loginOptions)
	if err != nil {
		log.Printf("create login options: %v", err)
		http.Error(w, "could not create login options", http.StatusInternalServerError)
		return
	}
	s.requests.Store(passkey.RequestID(request), demoLoginRequest{request: request, userID: userID})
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

	pending := request.(demoLoginRequest)
	userID := pending.userID
	if userID == "" {
		userID = response.UnauthenticatedUserID()
	}
	s.mu.RLock()
	u := s.usersByID[userID]
	var passkeys []string
	if u != nil {
		passkeys = append(passkeys, u.passkeys...)
	}
	s.mu.RUnlock()
	if u == nil {
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	result, err := s.rp.Login(response, pending.request, passkeys)
	if err != nil {
		log.Printf("verify login: %v", err)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}

	if !s.signInUser(w, u) {
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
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

func (s *demoServer) handleAuthenticatorReset(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	previous, err := s.accountStateLocked(nil)
	if err != nil {
		s.mu.Unlock()
		log.Printf("encode demo accounts for reset: %v", err)
		http.Error(w, "could not reset demo", http.StatusInternalServerError)
		return
	}
	if s.save != nil {
		empty, err := encodeAccountState(accountState{
			Version:  accountStateVersion,
			RPID:     s.rpID,
			Accounts: []savedAccount{},
		})
		if err != nil {
			s.mu.Unlock()
			log.Printf("encode empty demo accounts: %v", err)
			http.Error(w, "could not reset demo", http.StatusInternalServerError)
			return
		}
		if err := s.save(empty); err != nil {
			resetErr := fmt.Errorf("save empty demo accounts: %w", err)
			if rollbackErr := s.save(previous); rollbackErr != nil {
				resetErr = errors.Join(resetErr, fmt.Errorf("restore demo accounts: %w", rollbackErr))
			}
			s.mu.Unlock()
			log.Printf("reset demo: %v", resetErr)
			http.Error(w, "could not reset demo", http.StatusInternalServerError)
			return
		}
	}
	if err := s.resetAuthenticator(); err != nil {
		resetErr := fmt.Errorf("reset authenticator: %w", err)
		if s.save != nil {
			if rollbackErr := s.save(previous); rollbackErr != nil {
				resetErr = errors.Join(resetErr, fmt.Errorf("restore demo accounts: %w", rollbackErr))
			}
		}
		s.mu.Unlock()
		log.Printf("reset demo: %v", resetErr)
		http.Error(w, "could not reset authenticator", http.StatusInternalServerError)
		return
	}
	s.usersByName = make(map[string]*demoUser)
	s.usersByID = make(map[string]*demoUser)
	s.sessions = make(map[string]string)
	s.requests.Range(func(key, _ any) bool {
		s.requests.Delete(key)
		return true
	})
	s.mu.Unlock()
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
	s.setSessionCookie(w, token)
}

func (s *demoServer) signInUser(w http.ResponseWriter, user *demoUser) bool {
	token := rand.Text()
	s.mu.Lock()
	if s.usersByID[user.userID] != user {
		s.mu.Unlock()
		return false
	}
	s.sessions[token] = user.username
	s.mu.Unlock()
	s.setSessionCookie(w, token)
	return true
}

func (s *demoServer) setSessionCookie(w http.ResponseWriter, token string) {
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
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}
