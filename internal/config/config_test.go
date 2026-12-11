package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/raven-clown/airlock/policy/rules"
)

func envOf(m map[string]string) Env {
	return Env(m)
}

func TestParseDefaults(t *testing.T) {
	got, err := Parse(nil, envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, Default()) {
		t.Errorf("Parse(empty) = %+v, want %+v", got, Default())
	}
	if got.ListenAddr != "127.0.0.1:8080" || got.Stdio.Identity != "local" || got.Audit.BufferSize != 4096 || got.Audit.OnOverflow != "drop" {
		t.Errorf("defaults = %+v", got)
	}
	if len(got.Audit.Sinks) != 1 || got.Audit.Sinks[0].Kind != "stdout" {
		t.Errorf("default sinks = %+v", got.Audit.Sinks)
	}
	if got.Audit.Retention != 720*time.Hour {
		t.Errorf("default retention = %v", got.Audit.Retention)
	}
	if got.Storage.Driver != "sqlite" || got.Storage.DSN != "file:airlock.db" {
		t.Errorf("default storage = %+v", got.Storage)
	}
}

func TestSettings(t *testing.T) {
	got, err := Parse([]byte("settings:\n  allowed_origins: [\"http://localhost:*\"]\n"), envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Settings.AllowedOrigins, []string{"http://localhost:*"}) {
		t.Errorf("settings = %+v", got.Settings)
	}
	if _, err := Parse([]byte("allowed_origins: [x]\n"), envOf(nil)); err == nil || !strings.Contains(err.Error(), "allowed_origins") {
		t.Errorf("top-level allowed_origins: error = %v", err)
	}
}

func TestRoleBindings(t *testing.T) {
	got, err := Parse([]byte("role_bindings:\n  - {name: admins, subjects: [\"group:ops\"], role: admin}\n"), envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := []RoleBinding{{Name: "admins", Subjects: []string{"group:ops"}, Role: RoleAdmin}}
	if !reflect.DeepEqual(got.RoleBindings, want) {
		t.Errorf("role bindings = %+v", got.RoleBindings)
	}
}

func TestEnvOverride(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		check   func(*Config) bool
		wantErr string
	}{
		{name: "top level", env: map[string]string{"AIRLOCK_LISTEN_ADDR": "0.0.0.0:9"}, check: func(c *Config) bool { return c.ListenAddr == "0.0.0.0:9" }},
		{name: "nested", env: map[string]string{"AIRLOCK_STDIO__IDENTITY": "me"}, check: func(c *Config) bool { return c.Stdio.Identity == "me" }},
		{name: "bool", env: map[string]string{"AIRLOCK_AUDIT__INCLUDE_ARGS": "true"}, check: func(c *Config) bool { return c.Audit.IncludeArgs }},
		{name: "storage", env: map[string]string{"AIRLOCK_STORAGE__DSN": "file:x.db"}, check: func(c *Config) bool { return c.Storage.DSN == "file:x.db" && c.Storage.Driver == "sqlite" }},
		{name: "int", env: map[string]string{"AIRLOCK_AUDIT__BUFFER_SIZE": "10"}, check: func(c *Config) bool { return c.Audit.BufferSize == 10 }},
		{name: "other prefix ignored", env: map[string]string{"LISTEN_ADDR": "x", "AIRLOCKX": "y"}, check: func(c *Config) bool { return c.ListenAddr == "127.0.0.1:8080" }},
		{name: "unknown", env: map[string]string{"AIRLOCK_NOPE": "1"}, wantErr: "AIRLOCK_NOPE: unknown key nope"},
		{name: "unknown nested", env: map[string]string{"AIRLOCK_STDIO__NOPE": "1"}, wantErr: "unknown key stdio.nope"},
		{name: "list", env: map[string]string{"AIRLOCK_SERVERS": "x"}, wantErr: "cannot override list key servers"},
		{name: "section", env: map[string]string{"AIRLOCK_STDIO": "x"}, wantErr: "cannot override section stdio"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse([]byte("listen_addr: 127.0.0.1:8080\n"), envOf(tt.env))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !tt.check(got) {
				t.Errorf("override not applied: %+v", got)
			}
		})
	}
}

func TestEnvOverrideWithoutFileKey(t *testing.T) {
	got, err := Parse(nil, envOf(map[string]string{"AIRLOCK_STDIO__IDENTITY": "me"}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Stdio.Identity != "me" || got.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("config = %+v", got)
	}
}

func TestUnknownKey(t *testing.T) {
	_, err := Parse([]byte("listen_adr: x\n"), envOf(nil))
	if err == nil || !strings.Contains(err.Error(), "listen_adr") || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("error = %v", err)
	}
}

func TestExpand(t *testing.T) {
	env := envOf(map[string]string{"A": "1", "B": "two", "EMPTY": ""}).Lookup
	tests := []struct {
		in, want, wantErr string
	}{
		{in: "${A}", want: "1"},
		{in: "x${A}-${B}y", want: "x1-twoy"},
		{in: "plain", want: "plain"},
		{in: "$A", want: "$A"},
		{in: "${MISSING}", wantErr: "variable MISSING is not set"},
		{in: "${A:-fallback}", want: "1"},
		{in: "${MISSING:-:8080}", want: ":8080"},
		{in: "${EMPTY:-fallback}", want: "fallback"},
		{in: "${MISSING:-}", want: ""},
		{in: "${MISSING:-x}${A:-y}", want: "x1"},
		{in: "${A:-x}${MISSING}", wantErr: "variable MISSING is not set"},
		{in: "${GITHUB_TOKEN}:${A}:${SLACK_TOKEN}", wantErr: "variables GITHUB_TOKEN, SLACK_TOKEN are not set"},
		{in: "${M2}${M1}${M2}${M3:-x}${M3}", wantErr: "variables M2, M1, M3 are not set"},
		{in: "${MISSING}-${MISSING}", wantErr: "variable MISSING is not set"},
		{in: "$${A}}", want: "$1}"},
		{in: "${A} # kept", want: "1 # kept"},
		{in: "${MISSING-fallback}", want: "${MISSING-fallback}"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := Expand(tt.in, env)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("Expand = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestProcessSettingsExpanded(t *testing.T) {
	doc := `
listen_addr: ${ADDR}
servers:
  - name: github
    transport: stdio
    command: gh-mcp
    env:
      TOKEN: ${GH}
`
	got, err := Parse([]byte(doc), envOf(map[string]string{"ADDR": "127.0.0.1:1"}))
	if err != nil {
		t.Fatal(err)
	}
	if got.ListenAddr != "127.0.0.1:1" {
		t.Errorf("listen_addr = %q", got.ListenAddr)
	}
	if got.Servers[0].Env["TOKEN"] != "${GH}" {
		t.Errorf("server env was expanded: %q", got.Servers[0].Env["TOKEN"])
	}
}

func TestProcessSettingMissingVar(t *testing.T) {
	_, err := Parse([]byte("listen_addr: ${NOPE}\n"), envOf(nil))
	if err == nil || !strings.Contains(err.Error(), "variable NOPE is not set") {
		t.Fatalf("error = %v", err)
	}
}

func TestServerDefaults(t *testing.T) {
	doc := `
servers:
  - name: a
    transport: streamable_http
    url: http://x/mcp
  - name: b
    transport: stdio
    command: b
    call_timeout: 5s
`
	got, err := Parse([]byte(doc), envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Servers[0].Auth.Mode != "none" || got.Servers[0].CallTimeout != 60*time.Second {
		t.Errorf("server a = %+v", got.Servers[0])
	}
	if got.Servers[1].CallTimeout != 5*time.Second {
		t.Errorf("server b timeout = %v", got.Servers[1].CallTimeout)
	}
}

func TestValidate(t *testing.T) {
	hexA := strings.Repeat("a", 64)
	hexB := strings.Repeat("b", 64)
	tests := []struct {
		name, doc, wantErr string
	}{
		{"bad server name", "servers:\n  - {name: ok, transport: stdio, command: x}\n  - {name: Bad, transport: stdio, command: x}\n", `servers[1].name: invalid server name "Bad"`},
		{"duplicate server", "servers:\n  - {name: a, transport: stdio, command: x}\n  - {name: a, transport: stdio, command: x}\n", `servers[1].name: duplicate "a"`},
		{"transport", "servers:\n  - {name: a, transport: sse, url: x}\n", "servers[0].transport: must be stdio or streamable_http"},
		{"stdio command", "servers:\n  - {name: a, transport: stdio}\n", "servers[0].command: required for stdio"},
		{"http url", "servers:\n  - {name: a, transport: streamable_http}\n", "servers[0].url: required for streamable_http"},
		{"auth mode", "servers:\n  - {name: a, transport: streamable_http, url: \"http://x\", auth: {mode: magic}}\n", "servers[0].auth.mode: must be none, static or forward"},
		{"bad url", "servers:\n  - {name: a, transport: streamable_http, url: \"logbook:8420/mcp\"}\n", "servers[0].url: must be an absolute http or https URL"},
		{"sink kind", "audit:\n  sinks: [{kind: kafka}]\n", `audit.sinks[0].kind: unknown sink "kafka"`},
		{"file sink path", "audit:\n  sinks: [{kind: file}]\n", "audit.sinks[0].path: required for file"},
		{"overflow", "audit:\n  on_overflow: maybe\n", "audit.on_overflow: must be drop or block"},
		{"key name", "api_keys:\n  - {sha256: " + hexA + "}\n", "api_keys[0].name: required"},
		{"key hash", "api_keys:\n  - {name: k, sha256: abc}\n", "api_keys[0].sha256: must be 64 hex characters"},
		{"duplicate key", "api_keys:\n  - {name: k, sha256: " + hexA + "}\n  - {name: k, sha256: " + hexB + "}\n", `api_keys[1].name: duplicate "k"`},
		{"rules", "rules:\n  - {name: r}\n", `rules: rule "r": no subjects`},
		{"retention", "audit:\n  retention: 0s\n", "audit.retention: must be positive"},
		{"driver", "storage:\n  driver: mysql\n", "storage.driver: must be sqlite or postgres"},
		{"dsn", "storage:\n  dsn: \"\"\n", "storage.dsn: required"},
		{"binding name", "role_bindings:\n  - {subjects: [\"*\"], role: member}\n", "role_bindings[0].name: required"},
		{"binding duplicate", "role_bindings:\n  - {name: a, subjects: [\"*\"], role: member}\n  - {name: a, subjects: [\"*\"], role: viewer}\n", `role_bindings[1].name: duplicate "a"`},
		{"binding role", "role_bindings:\n  - {name: a, subjects: [\"*\"], role: owner}\n", "role_bindings[0].role: must be admin, member or viewer"},
		{"binding subjects", "role_bindings:\n  - {name: a, role: admin}\n", "role_bindings[0].subjects: required"},
		{"profile limit", "profiles:\n  - {name: p, limits: {tools.bytes: 1}}\n", `profiles[0]: profile "p": unknown limit "tools.bytes"`},
		{"profile rate", "profiles:\n  - {name: p, limits: {requests: {rate: fast}}}\n", `profiles[0]: profile "p": requests: rate: rate "fast"`},
		{"profile name", "profiles:\n  - {limits: {}}\n", "profiles[0].name: required"},
		{"profile binding", "profiles:\n  - {name: p}\nprofile_bindings:\n  - {name: b, subject: \"user:a\", profile: q}\n", `profile_bindings[0].profile: unknown profile "q"`},
		{"default profile", "settings:\n  default_profile: gold\n", `settings.default_profile: unknown profile "gold"`},
		{"org profile", "settings:\n  org_profile: gold\n", `settings.org_profile: unknown profile "gold"`},
		{"oidc issuer", "settings:\n  oidc: {issuer: idp, audience: airlock}\n", `settings.oidc.issuer: "idp" must be an https URL`},
		{"oidc plain http", "settings:\n  oidc: {issuer: \"http://idp.example.com\", audience: airlock}\n", "settings.oidc.issuer"},
		{"oidc audience", "settings:\n  oidc: {issuer: \"https://idp\"}\n", "settings.oidc.audience: required"},
		{"oidc jwks", "settings:\n  oidc: {issuer: \"https://idp\", audience: a, jwks_url: keys}\n", "settings.oidc.jwks_url"},
		{"public url", "settings:\n  public_url: airlock.example\n", "settings.public_url"},
		{"sample ratio", "telemetry:\n  sample_ratio: 2\n", "telemetry.sample_ratio: must be from 0 to 1"},
		{"otlp endpoint", "telemetry:\n  otlp_endpoint: \"collector:4317\"\n", "telemetry.otlp_endpoint: must be an http or https URL"},
		{"max inflight", "limits:\n  max_inflight: -1\n", "limits.max_inflight: must be zero or more"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc), envOf(nil))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestProfilesAndTelemetry(t *testing.T) {
	doc := `
telemetry:
  otlp_endpoint: http://collector:4318
  otlp_headers: {x-key: "${KEY}"}
  sample_ratio: 0.5
limits:
  max_inflight: 100
settings:
  default_profile: free
  oidc: {issuer: "https://idp.example.com", audience: airlock}
profiles:
  - name: free
    priority: 1
    limits:
      requests: {rate: 60/m, concurrency: 4}
      tools.calls: {rate: 30/m}
      llm.tokens: {per_day: 100000}
profile_bindings:
  - {name: ops, subject: "group:ops", profile: free}
`
	cfg, err := Parse([]byte(doc), envOf(map[string]string{"KEY": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Telemetry.OTLPHeaders["x-key"] != "secret" || cfg.Telemetry.SampleRatio != 0.5 || cfg.Limits.MaxInflight != 100 {
		t.Fatalf("process keys: %+v %+v", cfg.Telemetry, cfg.Limits)
	}
	lc, err := cfg.LimitsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(lc.Profiles) != 1 || lc.Profiles[0].Requests.Concurrency != 4 || lc.Profiles[0].ToolCalls.Rate.Count != 30 || lc.Default != "free" || len(lc.Bindings) != 1 {
		t.Fatalf("limits %+v", lc)
	}
	if cfg.Settings.OIDC.Audience != "airlock" {
		t.Fatalf("oidc %+v", cfg.Settings.OIDC)
	}
}

func TestValidateExported(t *testing.T) {
	cfg := Default()
	cfg.Rules = []rules.Rule{{Name: "r"}}
	if err := Validate(cfg); err == nil {
		t.Fatal("a rule with no subjects passed")
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "airlock.yaml")
	if err := os.WriteFile(path, []byte("listen_addr: 127.0.0.1:7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, envOf(nil))
	if err != nil || got.ListenAddr != "127.0.0.1:7" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), envOf(nil)); err == nil {
		t.Fatal("missing file loaded")
	}
}

func TestAllowedCommandsParse(t *testing.T) {
	doc := `stdio:
  allowed_commands:
    - "mcp-*"
    - command: npx
      args: ["-y", "@modelcontextprotocol/server-*"]
    - command: mcp-quiet
      args: []
`
	got, err := Parse([]byte(doc), envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := []AllowedCommand{
		{Command: "mcp-*"},
		{Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-*"}, PinArgs: true},
		{Command: "mcp-quiet", Args: []string{}, PinArgs: true},
	}
	if !reflect.DeepEqual(got.Stdio.AllowedCommands, want) {
		t.Fatalf("allowed_commands = %+v, want %+v", got.Stdio.AllowedCommands, want)
	}
	out, err := yaml.Marshal(got.Stdio)
	if err != nil {
		t.Fatal(err)
	}
	var back StdioConfig
	if err := yaml.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.AllowedCommands, want) {
		t.Fatalf("round trip = %+v, want %+v", back.AllowedCommands, want)
	}
}

func TestAllowedCommandsParseErrors(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"unknown key", "stdio:\n  allowed_commands:\n    - command: npx\n      argv: [\"-y\"]\n", "argv"},
		{"no command", "stdio:\n  allowed_commands:\n    - args: [\"-y\"]\n", "needs a command"},
		{"list entry", "stdio:\n  allowed_commands:\n    - [npx]\n", "command pattern or a mapping"},
		{"args not a list", "stdio:\n  allowed_commands:\n    - command: npx\n      args: -y\n", "line 4"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc), envOf(nil))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestAllowedCommandAllows(t *testing.T) {
	plain := AllowedCommand{Command: "mcp-*"}
	pinned := AllowedCommand{Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-*"}, PinArgs: true}
	none := AllowedCommand{Command: "mcp-quiet", PinArgs: true}
	tests := []struct {
		name    string
		entry   AllowedCommand
		command string
		args    []string
		want    bool
	}{
		{"plain, any args", plain, "mcp-github", []string{"stdio", "-e", "anything"}, true},
		{"plain, no args", plain, "mcp-github", nil, true},
		{"plain, other command", plain, "python", nil, false},
		{"pinned, matching", pinned, "npx", []string{"-y", "@modelcontextprotocol/server-memory"}, true},
		{"pinned, other command", pinned, "node", []string{"-y", "@modelcontextprotocol/server-memory"}, false},
		{"pinned, arg differs", pinned, "npx", []string{"-y", "evil-pkg"}, false},
		{"pinned, args out of place", pinned, "npx", []string{"@modelcontextprotocol/server-memory", "-y"}, false},
		{"pinned, extra arg", pinned, "npx", []string{"-y", "@modelcontextprotocol/server-memory", "-e"}, false},
		{"pinned, missing arg", pinned, "npx", []string{"-y"}, false},
		{"pinned, no args", pinned, "npx", nil, false},
		{"pinned empty, no args", none, "mcp-quiet", nil, true},
		{"pinned empty, an arg", none, "mcp-quiet", []string{"-v"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.entry.Allows(tc.command, tc.args); got != tc.want {
				t.Fatalf("Allows(%q, %q) = %v, want %v", tc.command, tc.args, got, tc.want)
			}
		})
	}
}
