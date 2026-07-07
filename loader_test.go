package wincertstore

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func TestLoaderUnmarshalCaddyfile(t *testing.T) {
	d := caddyfile.NewTestDispenser(`wincertstore {
		cert {
			store WebHosting
			location local_machine
			thumbprint aa:bb cc
			tag primary
			tag windows store
		}
		cert 00-11-22 {
			dns_name internal.example.test
		}
	}`)

	var loader Loader
	if err := loader.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile failed: %v", err)
	}

	if got, want := len(loader), 2; got != want {
		t.Fatalf("selector count: got %d, want %d", got, want)
	}

	first := loader[0]
	if first.Store != "WebHosting" {
		t.Fatalf("store: got %q", first.Store)
	}
	if first.Location != "local_machine" {
		t.Fatalf("location: got %q", first.Location)
	}
	if first.Thumbprint != "AABBCC" {
		t.Fatalf("thumbprint: got %q", first.Thumbprint)
	}
	if got, want := first.Tags, []string{"primary", "windows", "store"}; !sameStrings(got, want) {
		t.Fatalf("tags: got %#v, want %#v", got, want)
	}

	second := loader[1]
	if second.Thumbprint != "001122" {
		t.Fatalf("second thumbprint: got %q", second.Thumbprint)
	}
	if second.DNSName != "internal.example.test" {
		t.Fatalf("second dns_name: got %q", second.DNSName)
	}
}

func TestLoaderUnmarshalCaddyfileRequiresMatcher(t *testing.T) {
	d := caddyfile.NewTestDispenser(`wincertstore {
		store MY
		location current_user
	}`)

	var loader Loader
	if err := loader.UnmarshalCaddyfile(d); err == nil {
		t.Fatal("expected selector without matcher to fail")
	}
}

func TestLoaderUnmarshalCaddyfileAppliesTopLevelDefaults(t *testing.T) {
	d := caddyfile.NewTestDispenser(`wincertstore {
		store WebHosting
		location local_machine
		tag shared
		cert aa
		cert {
			thumbprint bb
			tag specific
		}
	}`)

	var loader Loader
	if err := loader.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile failed: %v", err)
	}

	for i, selector := range loader {
		if selector.Store != "WebHosting" {
			t.Fatalf("selector %d store: got %q", i, selector.Store)
		}
		if selector.Location != "local_machine" {
			t.Fatalf("selector %d location: got %q", i, selector.Location)
		}
	}
	if got, want := loader[0].Tags, []string{"shared"}; !sameStrings(got, want) {
		t.Fatalf("first tags: got %#v, want %#v", got, want)
	}
	if got, want := loader[1].Tags, []string{"shared", "specific"}; !sameStrings(got, want) {
		t.Fatalf("second tags: got %#v, want %#v", got, want)
	}
}

func TestCaddyfileDirectiveAdaptsTLSLoaderAndSelectionPolicy(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	out, _, err := adapter.Adapt([]byte(`example.test {
		wincertstore 11:22:aa {
			location local_machine
			tag corp-cert
		}
	}`), nil)
	if err != nil {
		t.Fatalf("adapt failed: %v", err)
	}

	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("unmarshal adapted config: %v", err)
	}

	apps := cfg["apps"].(map[string]any)
	tlsApp := apps["tls"].(map[string]any)
	certs := tlsApp["certificates"].(map[string]any)
	loaders := certs["wincertstore"].([]any)
	selector := loaders[0].(map[string]any)

	if selector["thumbprint"] != "1122AA" {
		t.Fatalf("adapted thumbprint: got %#v", selector["thumbprint"])
	}
	if selector["location"] != "local_machine" {
		t.Fatalf("adapted location: got %#v", selector["location"])
	}
	if got := selector["tags"].([]any); len(got) != 1 || got[0] != "corp-cert" {
		t.Fatalf("adapted tags: got %#v", selector["tags"])
	}

	httpApp := apps["http"].(map[string]any)
	servers := httpApp["servers"].(map[string]any)
	var server map[string]any
	for _, value := range servers {
		server = value.(map[string]any)
		break
	}
	policies := server["tls_connection_policies"].([]any)
	policy := policies[0].(map[string]any)
	selection := policy["certificate_selection"].(map[string]any)
	anyTag := selection["any_tag"].([]any)
	if len(anyTag) != 1 || anyTag[0] != "corp-cert" {
		t.Fatalf("cert selection any_tag: got %#v", anyTag)
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
