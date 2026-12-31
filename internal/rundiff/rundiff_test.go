package rundiff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pentkit/internal/store"
)

// Классификация находок между прогонами: новое / исправлено / всё ещё открыто.
func TestBuildClassifies(t *testing.T) {
	A := store.Finding{Type: store.TypeVuln, Target: "https://a.example.com/", Severity: store.SevHigh, Title: "CVE-1"}
	B := store.Finding{Type: store.TypeExposure, Target: "https://a.example.com/.git", Severity: store.SevMedium, Title: "Открыт .git"}
	C := store.Finding{Type: store.TypePort, Target: "a.example.com:443", Severity: store.SevInfo, Title: "443 open"}
	D := store.Finding{Type: store.TypeInjection, Target: "https://a.example.com/x?id=1", Severity: store.SevCritical, Title: "SQLi"}

	prev := []store.Finding{A, B, C}
	cur := []store.Finding{A, C, D} // B исправлено, D новое, A и C всё ещё открыты

	r := Build(prev, cur)
	if !r.HadPrev {
		t.Fatal("HadPrev должен быть true при наличии прошлого прогона")
	}
	if got := titles(r.New); len(got) != 1 || got[0] != "SQLi" {
		t.Errorf("New = %v, ожидалось [SQLi]", got)
	}
	if got := titles(r.Fixed); len(got) != 1 || got[0] != "Открыт .git" {
		t.Errorf("Fixed = %v, ожидалось [Открыт .git]", got)
	}
	if got := titles(r.Open); len(got) != 2 {
		t.Fatalf("Open = %v, ожидалось 2 (CVE-1, 443 open)", got)
	}
	// Open отсортирован по убыванию важности: high (CVE-1) раньше info (443 open).
	if r.Open[0].Title != "CVE-1" || r.Open[1].Title != "443 open" {
		t.Errorf("порядок Open неверный: %v", titles(r.Open))
	}
}

// Без прошлого прогона (prev пуст) — пустой результат без ошибки, секция не выводится.
func TestBuildNoPreviousIsEmpty(t *testing.T) {
	cur := []store.Finding{{Type: store.TypeVuln, Target: "x", Title: "y", Severity: store.SevHigh}}
	r := Build(nil, cur)
	if !r.Empty() {
		t.Error("без прошлого прогона результат должен быть Empty()")
	}
	if r.HadPrev || len(r.New) != 0 || len(r.Fixed) != 0 || len(r.Open) != 0 {
		t.Errorf("ожидался полностью пустой результат, получено %+v", r)
	}
}

// Списки сортируются по убыванию важности — детерминированный вывод.
func TestBuildSortsBySeverity(t *testing.T) {
	seed := store.Finding{Type: store.TypeHTTP, Target: "seed", Title: "seed", Severity: store.SevInfo}
	prev := []store.Finding{seed} // чтобы HadPrev=true
	cur := []store.Finding{
		seed, // открытая — на порядок New не влияет
		{Type: store.TypeParam, Target: "t1", Severity: store.SevLow, Title: "low-new"},
		{Type: store.TypeVuln, Target: "t2", Severity: store.SevCritical, Title: "crit-new"},
		{Type: store.TypeHeader, Target: "t3", Severity: store.SevMedium, Title: "med-new"},
	}
	got := titles(Build(prev, cur).New)
	want := []string{"crit-new", "med-new", "low-new"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("порядок New по важности неверен: %v, ожидалось %v", got, want)
	}
}

// Сопоставление идёт по стабильному ключу (type|target|title): смена важности и
// деталей — это ВСЁ ЕЩЁ ОТКРЫТО, а не «исправлено + новое». Для открытой находки
// берётся текущая версия (свежие важность/детали).
func TestBuildMatchesByStableKey(t *testing.T) {
	prev := []store.Finding{{Type: store.TypeVuln, Target: "https://a/", Severity: store.SevMedium, Title: "CVE-7", Detail: "старое"}}
	cur := []store.Finding{{Type: store.TypeVuln, Target: "https://a/", Severity: store.SevHigh, Title: "CVE-7", Detail: "новое"}}
	r := Build(prev, cur)
	if len(r.New) != 0 || len(r.Fixed) != 0 || len(r.Open) != 1 {
		t.Fatalf("ожидалось Open=1,New=0,Fixed=0; получено New=%d Fixed=%d Open=%d",
			len(r.New), len(r.Fixed), len(r.Open))
	}
	if r.Open[0].Severity != store.SevHigh || r.Open[0].Detail != "новое" {
		t.Errorf("для открытой находки должна использоваться текущая версия, получено %+v", r.Open[0])
	}
}

// Снимок прогона сохраняется и читается обратно без потерь (round-trip).
func TestSnapshotRoundTrip(t *testing.T) {
	dir := t.TempDir()
	in := []store.Finding{
		{Type: store.TypeVuln, Target: "https://a/", Severity: store.SevHigh, Title: "CVE-1"},
		{Type: store.TypeSecret, Target: "https://a/app.js", Severity: store.SevCritical, Title: "AWS-ключ"},
	}
	if _, err := Snapshot(dir, in); err != nil {
		t.Fatal(err)
	}
	out, err := LoadPrevious(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("загружено %d находок, ожидалось %d", len(out), len(in))
	}
	got := map[string]bool{}
	for _, f := range out {
		got[key(f)] = true
	}
	for _, f := range in {
		if !got[key(f)] {
			t.Errorf("находка %q не вернулась из снимка", key(f))
		}
	}
}

// Пустой каталог = первый прогон: LoadPrevious → (nil, nil), Build → Empty.
func TestLoadPreviousEmptyMeansFirstRun(t *testing.T) {
	prev, err := LoadPrevious(t.TempDir())
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if prev != nil {
		t.Errorf("на первом прогоне LoadPrevious должен вернуть nil, получено %d находок", len(prev))
	}
}

// Из нескольких снимков берётся самый свежий (лексически последнее имя = новейшее).
func TestLoadPreviousPicksNewest(t *testing.T) {
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	if err := os.MkdirAll(runs, 0o750); err != nil {
		t.Fatal(err)
	}
	writeSnap(t, filepath.Join(runs, "run-00000000000000000001.jsonl"),
		store.Finding{Type: store.TypeVuln, Target: "old", Title: "old", Severity: store.SevLow})
	writeSnap(t, filepath.Join(runs, "run-00000000000000000002.jsonl"),
		store.Finding{Type: store.TypeVuln, Target: "new", Title: "new", Severity: store.SevHigh})
	got, err := LoadPrevious(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Target != "new" {
		t.Fatalf("LoadPrevious должен вернуть самый свежий снимок, получено %v", targets(got))
	}
}

// Сквозной сценарий: снимок прогона 1 → сравнение прогона 2 с ним даёт корректный diff.
func TestSnapshotThenBuild(t *testing.T) {
	dir := t.TempDir()
	run1 := []store.Finding{
		{Type: store.TypeVuln, Target: "https://a/", Severity: store.SevHigh, Title: "CVE-1"},
		{Type: store.TypeExposure, Target: "https://a/.env", Severity: store.SevMedium, Title: "Открыт .env"},
	}
	if _, err := Snapshot(dir, run1); err != nil {
		t.Fatal(err)
	}
	prev, err := LoadPrevious(dir)
	if err != nil {
		t.Fatal(err)
	}
	run2 := []store.Finding{
		{Type: store.TypeVuln, Target: "https://a/", Severity: store.SevHigh, Title: "CVE-1"}, // открыта
		{Type: store.TypeInjection, Target: "https://a/x?id=1", Severity: store.SevCritical, Title: "SQLi"}, // новая
		// .env исправлен — отсутствует в run2
	}
	r := Build(prev, run2)
	if !r.HadPrev {
		t.Fatal("после снимка прошлый прогон должен определяться")
	}
	if got := titles(r.New); len(got) != 1 || got[0] != "SQLi" {
		t.Errorf("New = %v, ожидалось [SQLi]", got)
	}
	if got := titles(r.Fixed); len(got) != 1 || got[0] != "Открыт .env" {
		t.Errorf("Fixed = %v, ожидалось [Открыт .env]", got)
	}
	if got := titles(r.Open); len(got) != 1 || got[0] != "CVE-1" {
		t.Errorf("Open = %v, ожидалось [CVE-1]", got)
	}
}

func titles(fs []store.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}

func targets(fs []store.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Target
	}
	return out
}

func writeSnap(t *testing.T, path string, fs ...store.Finding) {
	t.Helper()
	var b strings.Builder
	for _, f := range fs {
		line, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o640); err != nil {
		t.Fatal(err)
	}
}
