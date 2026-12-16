package mcpserver

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/speakeasy-api/restricted-sql-mcp/internal/multidb"
	"github.com/speakeasy-api/restricted-sql-mcp/internal/policy"
)

func TestToolAnnotations(t *testing.T) {
	wantAll := map[string]map[string]any{
		"execute_sql_readonly": {
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
		"explain_query": {
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
		"list_schemas": {
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
		"list_objects": {
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
		"get_object_details": {
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
		"list_databases": {
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
		"begin_transaction": {
			"readOnlyHint":    false,
			"destructiveHint": false,
			"idempotentHint":  false,
			"openWorldHint":   false,
		},
		"execute_sql_write": {
			"readOnlyHint":    false,
			"destructiveHint": true,
			"idempotentHint":  false,
			"openWorldHint":   false,
		},
		"commit_transaction": {
			"readOnlyHint":    false,
			"destructiveHint": true,
			"idempotentHint":  false,
			"openWorldHint":   false,
		},
		"rollback_transaction": {
			"readOnlyHint":    false,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
	}

	t.Run("all tools advertise explicit wire annotations", func(t *testing.T) {
		pol := &policy.Policy{
			Dialect:       policy.Postgres,
			DefaultSchema: "public",
			WritesEnabled: true,
			MaxRows:       100,
		}
		dbs := multidb.New(multidb.Options{
			Default: &multidb.Instance{Name: "app", Policy: pol},
		})
		srv := New(Deps{
			Policy:          pol,
			Version:         "test",
			DefaultDatabase: "app",
			Databases:       dbs,
		})

		tools := listToolsOverMCP(t, srv)
		if len(tools) != len(wantAll) {
			t.Fatalf("listed %d tools, want %d", len(tools), len(wantAll))
		}
		for _, tool := range tools {
			want, ok := wantAll[tool.Name]
			if !ok {
				t.Fatalf("unexpected tool %q", tool.Name)
			}
			if tool.Annotations == nil {
				t.Fatalf("%s: nil annotations", tool.Name)
			}
			got := wireAnnotations(t, tool)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s: annotations = %v, want %v", tool.Name, got, want)
			}
		}
	})

	t.Run("readonly server advertises only read-only non-destructive tools", func(t *testing.T) {
		pol := &policy.Policy{
			Dialect:       policy.Postgres,
			DefaultSchema: "public",
			WritesEnabled: false,
			MaxRows:       100,
		}
		srv := New(Deps{
			Policy:  pol,
			Version: "test",
		})

		tools := listToolsOverMCP(t, srv)
		if len(tools) != 5 {
			t.Fatalf("listed %d tools, want 5", len(tools))
		}
		for _, tool := range tools {
			got := wireAnnotations(t, tool)
			if got["readOnlyHint"] != true || got["destructiveHint"] != false {
				t.Errorf("%s: read-only server tool must satisfy readOnlyHint=true and destructiveHint=false, got %v", tool.Name, got)
			}
		}
	})
}

func listToolsOverMCP(t *testing.T, srv *mcp.Server) []*mcp.Tool {
	t.Helper()
	ctx := context.Background()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := srv.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("connect server: %v", err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })

	res, err := clientSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	return res.Tools
}

func wireAnnotations(t *testing.T, tool *mcp.Tool) map[string]any {
	t.Helper()
	raw, err := json.Marshal(tool)
	if err != nil {
		t.Fatalf("%s: marshal tool: %v", tool.Name, err)
	}
	var decoded struct {
		Annotations map[string]any `json:"annotations"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("%s: unmarshal tool: %v", tool.Name, err)
	}
	return decoded.Annotations
}
