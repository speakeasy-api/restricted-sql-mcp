package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/speakeasy-api/restricted-sql-mcp/internal/caller"
	"github.com/speakeasy-api/restricted-sql-mcp/internal/tunnelidentity"
)

func TestCallerAuthentication(t *testing.T) {
	var claims *tunnelidentity.Claims
	var verifyErr error
	var got caller.Identity
	var reached bool
	handler := callerAuthentication(func(*http.Request) (*tunnelidentity.Claims, error) { return claims, verifyErr })(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			got, _ = caller.From(r.Context())
			if c, _ := r.Context().Value(identityContextKey{}).(*tunnelidentity.Claims); c != claims {
				t.Error("claims were not stored for the method middleware")
			}
		}))
	serve := func() int {
		reached, got = false, caller.Identity{}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
		return rec.Code
	}

	verifyErr = errors.New("bad assertion")
	if code := serve(); code != http.StatusForbidden || reached {
		t.Fatalf("invalid assertion: code %d, reached %v", code, reached)
	}
	verifyErr, claims = nil, &tunnelidentity.Claims{}
	if code := serve(); code != http.StatusForbidden || reached {
		t.Fatalf("assertion without subject: code %d, reached %v", code, reached)
	}
	claims = &tunnelidentity.Claims{Email: "someone@example.com"}
	claims.Subject, claims.ID = "user:123", "jti-1"
	if code := serve(); code != http.StatusOK || !reached {
		t.Fatalf("valid assertion: code %d, reached %v", code, reached)
	}
	want := caller.Identity{Subject: "user:123", Email: "someone@example.com", AssertionID: "jti-1"}
	if got != want {
		t.Fatalf("caller = %+v, want %+v", got, want)
	}
}
