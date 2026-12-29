package correlate

import (
	"testing"

	"pentkit/internal/store"
)

// Многостадийная цепочка на одном хосте должна собраться, шаги — в порядке
// kill-chain, и дотягивать до импакта (SQLi = critical-признак).
func TestBuildChain(t *testing.T) {
	findings := []store.Finding{
		{Type: store.TypeExposure, Target: "https://app.example.com/.git/config",
			Severity: store.SevHigh, Title: "Открыт /.git/config", Tags: []string{"vcs-exposure", "source-leak"}},
		{Type: store.TypeInjection, Target: "https://app.example.com/item?id=1",
			Severity: store.SevHigh, Title: "SQL-инъекция в id"},
		{Type: store.TypePort, Target: "app.example.com:443", Severity: store.SevInfo, Title: "443/tcp open"},
	}
	chains := Build(findings)
	if len(chains) != 1 {
		t.Fatalf("ожидалась 1 цепочка, получено %d", len(chains))
	}
	c := chains[0]
	if c.Host != "app.example.com" {
		t.Errorf("host = %q, хотим app.example.com", c.Host)
	}
	// .git (source-leak) → PhCreds, SQLi → PhExploit. Порт (info-разведка) не шаг.
	if len(c.Steps) != 2 {
		t.Fatalf("шагов = %d, хотим 2 (.git + SQLi)", len(c.Steps))
	}
	if c.Steps[0].Phase != PhCreds || c.Steps[1].Phase != PhExploit {
		t.Errorf("порядок стадий неверный: %v → %v", c.Steps[0].Phase, c.Steps[1].Phase)
	}
	if !c.Impact {
		t.Error("цепочка с SQLi должна быть помечена как доходящая до импакта")
	}
	if c.MaxSev != store.SevHigh {
		t.Errorf("MaxSev = %q, хотим high", c.MaxSev)
	}
}

// Одна находка (одна стадия) — не цепочка.
func TestBuildSinglePhaseNoChain(t *testing.T) {
	findings := []store.Finding{
		{Type: store.TypeVuln, Target: "https://x.example.com/", Severity: store.SevMedium, Title: "CVE-2021-0000"},
		{Type: store.TypeSubdomain, Target: "x.example.com", Severity: store.SevInfo, Title: "поддомен"},
	}
	if chains := Build(findings); len(chains) != 0 {
		t.Fatalf("одностадийный хост не должен давать цепочку, получено %d", len(chains))
	}
}

// Учётки, найденные на одном хосте организации, усиливают цепочку на другом её
// хосте (кросс-хостовая связка по регистрируемому домену).
func TestBuildCrossHostCreds(t *testing.T) {
	findings := []store.Finding{
		{Type: store.TypeSecret, Target: "https://www.example.com/app.js",
			Severity: store.SevHigh, Title: "AWS-ключ в app.js"},
		{Type: store.TypeBypass, Target: "https://api.example.com/admin",
			Severity: store.SevMedium, Title: "Обход 403 на /admin"},
	}
	chains := Build(findings)
	// api.example.com: Access(bypass) + доклеенные Creds(secret с www) = цепочка.
	var api *Chain
	for i := range chains {
		if chains[i].Host == "api.example.com" {
			api = &chains[i]
		}
	}
	if api == nil {
		t.Fatalf("ожидалась цепочка на api.example.com; получено: %+v", chains)
	}
	var hasCreds bool
	for _, s := range api.Steps {
		if s.Phase == PhCreds {
			hasCreds = true
		}
	}
	if !hasCreds {
		t.Error("учётки с www.example.com должны были подклеиться к цепочке api.example.com")
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"https://app.example.com:8443/path": "app.example.com",
		"app.example.com:443":               "app.example.com",
		"APP.Example.com":                   "app.example.com",
		"admin@corp.example.com":            "corp.example.com",
		"":                                  "",
	}
	for in, want := range cases {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, хотим %q", in, got, want)
		}
	}
}

func TestRegistrable(t *testing.T) {
	cases := map[string]string{
		"a.b.example.com": "example.com",
		"example.com":     "example.com",
		"10.0.0.1":        "10.0.0.1",
	}
	for in, want := range cases {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, хотим %q", in, got, want)
		}
	}
}
