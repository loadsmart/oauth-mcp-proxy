package oauth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestBuildTokenResponsePreservesRefreshToken(t *testing.T) {
	token := &oauth2.Token{
		AccessToken: "access-new",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(time.Hour),
		// IdP omitted refresh_token on refresh
	}

	resp := buildTokenResponse(token, "refresh-original")
	if got := resp["refresh_token"]; got != "refresh-original" {
		t.Fatalf("refresh_token = %v, want refresh-original", got)
	}
	if _, ok := resp["expires_in"]; !ok {
		t.Fatal("expected expires_in when Expiry is set")
	}
	if expiresIn, ok := resp["expires_in"].(int); !ok || expiresIn <= 0 {
		t.Fatalf("expires_in = %v, want positive int", resp["expires_in"])
	}
}

func TestBuildTokenResponsePrefersRotatedRefreshToken(t *testing.T) {
	token := &oauth2.Token{
		AccessToken:  "access-new",
		TokenType:    "Bearer",
		RefreshToken: "refresh-rotated",
		Expiry:       time.Now().Add(time.Hour),
	}

	resp := buildTokenResponse(token, "refresh-original")
	if got := resp["refresh_token"]; got != "refresh-rotated" {
		t.Fatalf("refresh_token = %v, want refresh-rotated", got)
	}
}

func TestBuildTokenResponseOmitsExpiresInWhenExpiryZero(t *testing.T) {
	token := &oauth2.Token{
		AccessToken:  "access",
		TokenType:    "Bearer",
		RefreshToken: "refresh",
		// Expiry zero
	}

	resp := buildTokenResponse(token, "")
	if _, ok := resp["expires_in"]; ok {
		t.Fatalf("expires_in = %v, want omitted for zero Expiry", resp["expires_in"])
	}
	if got := resp["refresh_token"]; got != "refresh" {
		t.Fatalf("refresh_token = %v, want refresh", got)
	}
}

func TestBuildTokenResponseOmitsNegativeExpiresIn(t *testing.T) {
	token := &oauth2.Token{
		AccessToken: "access",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(-time.Minute),
	}

	resp := buildTokenResponse(token, "")
	if _, ok := resp["expires_in"]; ok {
		t.Fatalf("expires_in = %v, want omitted when already expired", resp["expires_in"])
	}
}

func TestHandleTokenRefreshPreservesRefreshTokenAndSafeExpiresIn(t *testing.T) {
	var sawRefreshGrant bool
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "refresh_token" {
			t.Errorf("grant_type = %q, want refresh_token", r.Form.Get("grant_type"))
		}
		if r.Form.Get("refresh_token") != "refresh-original" {
			t.Errorf("refresh_token = %q, want refresh-original", r.Form.Get("refresh_token"))
		}
		sawRefreshGrant = true
		w.Header().Set("Content-Type", "application/json")
		// JumpCloud-style: new access token, no refresh_token, no expires_in
		_, _ = io.WriteString(w, `{"access_token":"access-new","token_type":"bearer"}`)
	}))
	defer idp.Close()

	handler := &OAuth2Handler{
		config: &OAuth2Config{Mode: "proxy"},
		oauth2Config: &oauth2.Config{
			ClientID:     "test-client",
			ClientSecret: "test-secret",
			Endpoint:     oauth2.Endpoint{TokenURL: idp.URL},
		},
		logger: &defaultLogger{},
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"refresh-original"},
		"client_id":     {"test-client"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.HandleToken(rec, req)

	if !sawRefreshGrant {
		t.Fatal("expected IdP token endpoint to be called")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}

	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got := body["access_token"]; got != "access-new" {
		t.Errorf("access_token = %v, want access-new", got)
	}
	if got := body["refresh_token"]; got != "refresh-original" {
		t.Errorf("refresh_token = %v, want refresh-original (preserved)", got)
	}
	if _, ok := body["expires_in"]; ok {
		t.Errorf("expires_in = %v, want omitted when IdP omits expiry", body["expires_in"])
	}
}

func TestHandleTokenRefreshLogsIdPErrorBody(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"The refresh token expired."}`)
	}))
	defer idp.Close()

	logger := &capturingLogger{}
	handler := &OAuth2Handler{
		config: &OAuth2Config{Mode: "proxy"},
		oauth2Config: &oauth2.Config{
			ClientID:     "test-client",
			ClientSecret: "test-secret",
			Endpoint:     oauth2.Endpoint{TokenURL: idp.URL},
		},
		logger: logger,
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"refresh-expired"},
		"client_id":     {"test-client"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.HandleToken(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502, body=%s", rec.Code, rec.Body.String())
	}
	joined := strings.Join(logger.errors, "\n")
	if !strings.Contains(joined, "Refresh token exchange failed") {
		t.Fatalf("expected refresh failure log, got: %s", joined)
	}
	if !strings.Contains(joined, "idp_status=400") {
		t.Fatalf("expected idp_status in log, got: %s", joined)
	}
	if !strings.Contains(joined, "refresh token expired") {
		t.Fatalf("expected truncated IdP body in log, got: %s", joined)
	}
}

type capturingLogger struct {
	errors []string
}

func (l *capturingLogger) Debug(string, ...interface{}) {}
func (l *capturingLogger) Info(string, ...interface{})  {}
func (l *capturingLogger) Warn(string, ...interface{})  {}
func (l *capturingLogger) Error(msg string, args ...interface{}) {
	l.errors = append(l.errors, fmt.Sprintf(msg, args...))
}
