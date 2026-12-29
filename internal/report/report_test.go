package report

import (
	"os"
	"strings"
	"testing"

	"pentkit/internal/config"
	"pentkit/internal/store"
)

func TestGenerateIncludesChecklistAndDorks(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Add(store.Finding{Target: "https://bank.uz", Type: store.TypeJWT, Severity: store.SevCritical,
		Title: "JWT подписан слабым секретом", Detail: "секрет: secret"})
	st.Add(store.Finding{Target: "api.nbu.uz", Type: store.TypeSubdomain, Severity: store.SevInfo,
		Title: "Поддомен: жив (HTTP)", Tags: []string{"live", "http"}})
	st.Add(store.Finding{Target: "nbu.uz", Type: store.TypeOSINT, Severity: store.SevInfo,
		Title: "Найдено почт: 2", Tags: []string{"osint", "emails"}})
	st.Close()

	cfg := &config.Config{}
	cfg.Engagement.Name = "test-run"
	cfg.Engagement.Client = "NBU"
	cfg.Engagement.Authorization = "Договор №1"
	cfg.Scope.Domains = []string{"nbu.uz"}

	path, err := Generate(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	htmlDoc := readFile(t, path)
	mdDoc := readFile(t, strings.TrimSuffix(path, ".html")+".md")

	for _, want := range []string{"Поверхность атаки", "Живых поддоменов", "Почт (OSINT)"} {
		if !strings.Contains(htmlDoc, want) {
			t.Errorf("HTML-отчёт не содержит сводку поверхности %q", want)
		}
		if !strings.Contains(mdDoc, want) {
			t.Errorf("MD-отчёт не содержит сводку поверхности %q", want)
		}
	}
	for _, want := range []string{"Ручная проверка", "IDOR", "Transaction replay", "Mass assignment"} {
		if !strings.Contains(htmlDoc, want) {
			t.Errorf("HTML-отчёт не содержит чеклист-пункт %q", want)
		}
		if !strings.Contains(mdDoc, want) {
			t.Errorf("MD-отчёт не содержит чеклист-пункт %q", want)
		}
	}
	for _, want := range []string{"google.com/search", "site%3Anbu.uz", "JWT подписан слабым секретом"} {
		if !strings.Contains(htmlDoc, want) {
			t.Errorf("HTML-отчёт не содержит %q", want)
		}
	}
}

// Секция «Цепочки атак» должна появляться в обоих форматах, когда находки одного
// хоста связываются в многостадийный путь компрометации.
func TestGenerateIncludesAttackChains(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Add(store.Finding{Target: "https://shop.example.com/.git/config", Type: store.TypeExposure,
		Severity: store.SevHigh, Title: "Открыт /.git/config", Tags: []string{"vcs-exposure", "source-leak"}})
	st.Add(store.Finding{Target: "https://shop.example.com/p?id=1", Type: store.TypeInjection,
		Severity: store.SevHigh, Title: "SQL-инъекция в id"})
	st.Close()

	cfg := &config.Config{}
	cfg.Engagement.Name = "chain-run"
	cfg.Engagement.Authorization = "Договор"
	cfg.Scope.Domains = []string{"example.com"}

	path, err := Generate(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	htmlDoc := readFile(t, path)
	mdDoc := readFile(t, strings.TrimSuffix(path, ".html")+".md")
	for _, want := range []string{"Цепочки атак", "shop.example.com", "Эксплуатация", "SQL-инъекция"} {
		if !strings.Contains(htmlDoc, want) {
			t.Errorf("HTML-отчёт не содержит %q в секции цепочек", want)
		}
		if !strings.Contains(mdDoc, want) {
			t.Errorf("MD-отчёт не содержит %q в секции цепочек", want)
		}
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("чтение %s: %v", p, err)
	}
	return string(b)
}
