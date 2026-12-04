package caller

import (
	"context"
	"encoding/json"
	"testing"
)

func TestFromRequiresSubject(t *testing.T) {
	if _, ok := From(context.Background()); ok {
		t.Fatal("empty context reported a caller")
	}
	if _, ok := From(With(context.Background(), Identity{Email: "a@example.com"})); ok {
		t.Fatal("identity without subject reported as a caller")
	}
	id := Identity{Subject: "user:123", Email: "a@example.com", AssertionID: "jti"}
	got, ok := From(With(context.Background(), id))
	if !ok || got != id {
		t.Fatalf("From = %+v, %v; want %+v", got, ok, id)
	}
}

func TestLogComment(t *testing.T) {
	id := Identity{Subject: "user:123", Email: "o'brien@example.com", AssertionID: "jti"}
	var got map[string]string
	if err := json.Unmarshal([]byte(id.LogComment()), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"source": "restrictedsql-mcp", "subject": "user:123", "email": "o'brien@example.com", "assertion_id": "jti"}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("log comment %s = %q, want %q (%v)", k, got[k], v, got)
		}
	}
}
