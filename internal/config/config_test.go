package config

import (
	"strings"
	"testing"
)

func TestDatabasesFlag(t *testing.T) {
	env := func(string) string { return "" }
	base := []string{"--dialect", "postgres", "--dsn", "postgres://u:p@h:5432/app", "--read-tables", "app.*"}
	c, err := ParseFlags(append(base, "--databases", "^app_preview_pr_[0-9]+$"), env, "test")
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabasesRE == nil || !c.DatabasesRE.MatchString("app_preview_pr_12") || c.DefaultDatabase() != "app" {
		t.Fatalf("config = %+v", c)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"clickhouse": {[]string{"--dialect", "clickhouse", "--dsn", "clickhouse://h:9000/app", "--read-tables", "t", "--databases", "x"}, "postgres only"},
		"annotations": {[]string{"--dialect", "postgres", "--dsn", "postgres://u:p@h/app", "--columns-from-annotations", "safe",
			"--connection-level-security", "--databases", "x"}, "columns-from-annotations"},
		"regex":       {append(append([]string{}, base...), "--databases", "("), "invalid regular expression"},
		"no database": {[]string{"--dialect", "postgres", "--dsn", "postgres://u:p@h:5432", "--read-tables", "t", "--databases", "x"}, "names its database"},
		"keyvalue":    {[]string{"--dialect", "postgres", "--dsn", "host=h dbname=app", "--read-tables", "t", "--databases", "x"}, "names its database"},
	} {
		if _, err := ParseFlags(tc.args, env, "test"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestHealthListenFlag(t *testing.T) {
	env := func(string) string { return "" }
	base := []string{"--dialect", "postgres", "--dsn", "postgres://u:p@h:5432/app", "--read-tables", "app.*"}
	c, err := ParseFlags(append(base, "--health-listen", "0.0.0.0:8081"), env, "test")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:8080" || c.HealthListen != "0.0.0.0:8081" {
		t.Fatalf("config = %+v", c)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"stdio":       {append(append([]string{}, base...), "--transport", "stdio", "--health-listen", ":8081"), "requires --transport http"},
		"same as mcp": {append(append([]string{}, base...), "--listen", "127.0.0.1:8080", "--health-listen", "127.0.0.1:8080"), "must differ from --listen"},
	} {
		if _, err := ParseFlags(tc.args, env, "test"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestRequireCallerIdentityFlag(t *testing.T) {
	vars := map[string]string{
		"TUNNEL_GATEWAY_URL":          "wss://tunnel.example.com/connect",
		"TUNNEL_KEY":                  "key",
		"RESTRICTED_SQL_AUDIENCE":     "tunneled-mcp-server:abc",
		"RESTRICTED_SQL_ORGANIZATION": "org",
	}
	env := func(k string) string { return vars[k] }
	base := []string{"--dialect", "clickhouse", "--dsn", "clickhouse://u:p@h:9440/gram?secure=true", "--read-tables", "gram.t",
		"--tunnel", "--tunnel-only", "--require-caller-identity"}
	c, err := ParseFlags(base, env, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !c.RequireCallerIdentity || c.ReplicaIssuer != "https://tunnel.example.com" {
		t.Fatalf("config = %+v", c)
	}
	for name, tc := range map[string]struct {
		args  []string
		unset string
		set   map[string]string
		want  string
	}{
		"no tunnel-only": {args: []string{"--dialect", "clickhouse", "--dsn", "clickhouse://h:9000/gram", "--read-tables", "gram.t", "--tunnel", "--require-caller-identity"}, want: "requires --tunnel-only"},
		"no audience":    {args: base, unset: "RESTRICTED_SQL_AUDIENCE", want: "RESTRICTED_SQL_AUDIENCE"},
		"no org":         {args: base, unset: "RESTRICTED_SQL_ORGANIZATION", want: "RESTRICTED_SQL_ORGANIZATION"},
		"insecure":       {args: base, set: map[string]string{"TUNNEL_GATEWAY_URL": "ws://tunnel.example.com/connect"}, want: "secure (wss)"},
	} {
		env := func(k string) string {
			if k == tc.unset {
				return ""
			}
			if v, ok := tc.set[k]; ok {
				return v
			}
			return vars[k]
		}
		if _, err := ParseFlags(tc.args, env, "test"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
