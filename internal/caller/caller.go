// Package caller carries the verified identity of the person behind a tool
// call from the HTTP layer down to the database backends, so queries can be
// attributed to them in the database's own logs.
package caller

import (
	"context"
	"encoding/json"
)

// Identity is a caller verified from a signed tunnel assertion.
type Identity struct {
	Subject     string `json:"subject"`
	Email       string `json:"email,omitempty"`
	AssertionID string `json:"assertion_id,omitempty"`
}

type contextKey struct{}

// With returns ctx carrying id.
func With(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// From returns the caller carried by ctx, if any.
func From(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(contextKey{}).(Identity)
	return id, ok && id.Subject != ""
}

// LogComment renders id as the JSON object written to ClickHouse's
// log_comment setting, so system.query_log can be filtered with
// JSONExtractString(log_comment, 'email').
func (id Identity) LogComment() string {
	raw, _ := json.Marshal(struct {
		Source string `json:"source"`
		Identity
	}{Source: "restrictedsql-mcp", Identity: id})
	return string(raw)
}
