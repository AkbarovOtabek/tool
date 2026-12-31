// Package rundiff сравнивает текущий прогон с предыдущим и классифицирует находки:
// НОВОЕ (есть сейчас, не было раньше), ИСПРАВЛЕНО (было раньше, нет сейчас) и ВСЁ
// ЕЩЁ ОТКРЫТО (присутствует в обоих прогонах). Это следующий модуль аналитического
// слоя после движка корреляции: он показывает прогресс ремедиации между сканами.
//
// Снимок каждого прогона складывается на диск в каталог работы (<dir>/runs) тем же
// форматом JSONL, что и store.findings.jsonl. Сопоставление находок между прогонами
// идёт по тому же стабильному ключу, что и дедуп в store (store.makeID — SHA1 от
// lowercased "type|target|title"): готовый Finding.ID, а при его отсутствии — сама
// тройка type|target|title (identity тот же).
//
// Детерминированно, оффлайн, без внешних зависимостей (как internal/correlate):
// работает только с уже собранными находками, ничего в сеть не ходит.
package rundiff

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pentkit/internal/store"
)

// runsSubdir — подкаталог с историей прогонов внутри каталога работы.
const runsSubdir = "runs"

// sevRank — вес важности для сортировки вывода (свой, т.к. в store он приватный).
var sevRank = map[store.Severity]int{
	store.SevCritical: 5, store.SevHigh: 4, store.SevMedium: 3, store.SevLow: 2, store.SevInfo: 1,
}

// Result — результат сравнения двух прогонов. Списки отсортированы по убыванию
// важности (затем по цели и заголовку) — детерминированно.
type Result struct {
	New     []store.Finding // появились с прошлого прогона
	Fixed   []store.Finding // были в прошлом прогоне, сейчас отсутствуют (вероятно, устранены)
	Open    []store.Finding // присутствуют в обоих прогонах (всё ещё открыто)
	HadPrev bool            // был ли прошлый прогон (на первом прогоне секцию diff не выводим)
}

// Empty сообщает, что выводить нечего: прошлого прогона не было, сравнивать не с чем.
func (r Result) Empty() bool { return !r.HadPrev }

// Build сравнивает находки прошлого (prev) и текущего (cur) прогонов и раскладывает
// их на новые/исправленные/открытые. Если прошлого прогона нет (prev пуст) —
// возвращает пустой результат без ошибки (HadPrev=false): сравнивать не с чем.
func Build(prev, cur []store.Finding) Result {
	if len(prev) == 0 {
		return Result{} // первый прогон: прошлого состояния нет
	}
	prevByKey := index(prev)
	curByKey := index(cur)

	r := Result{HadPrev: true}
	for k, f := range curByKey {
		if _, ok := prevByKey[k]; ok {
			r.Open = append(r.Open, f) // есть в обоих — всё ещё открыто
		} else {
			r.New = append(r.New, f) // появилось в текущем прогоне
		}
	}
	for k, f := range prevByKey {
		if _, ok := curByKey[k]; !ok {
			r.Fixed = append(r.Fixed, f) // было раньше, сейчас нет — вероятно, устранено
		}
	}
	// Карты обходятся в случайном порядке — сортируем, чтобы вывод был стабильным.
	sortFindings(r.New)
	sortFindings(r.Fixed)
	sortFindings(r.Open)
	return r
}

// Snapshot сохраняет находки прогона в историю (<dir>/runs/run-<ts>.jsonl) тем же
// форматом JSONL, что и store. Имя файла — UnixNano с нулевым дополнением до 20
// знаков: лексическая сортировка имён совпадает с хронологической. Возвращает путь.
func Snapshot(dir string, findings []store.Finding) (string, error) {
	runsDir := filepath.Join(dir, runsSubdir)
	if err := os.MkdirAll(runsDir, 0o750); err != nil {
		return "", err
	}
	path := filepath.Join(runsDir, fmt.Sprintf("run-%020d.jsonl", time.Now().UTC().UnixNano()))
	var b strings.Builder
	for _, f := range findings {
		line, err := json.Marshal(f)
		if err != nil {
			continue
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o640); err != nil {
		return "", err
	}
	return path, nil
}

// LoadPrevious загружает самый свежий снимок прошлого прогона из <dir>/runs.
// Снимков нет (первый прогон) — возвращает (nil, nil), без ошибки. Вызывать ДО
// Snapshot текущего прогона, иначе «прошлым» окажется только что сохранённый снимок.
func LoadPrevious(dir string) ([]store.Finding, error) {
	runsDir := filepath.Join(dir, runsSubdir)
	entries, err := os.ReadDir(runsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // каталога истории ещё нет — это первый прогон
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if n := e.Name(); strings.HasPrefix(n, "run-") && strings.HasSuffix(n, ".jsonl") {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	sort.Strings(names) // лексически = хронологически (фиксированная ширина имени)
	return loadJSONL(filepath.Join(runsDir, names[len(names)-1]))
}

// loadJSONL читает находки из файла JSONL (по одной на строку).
func loadJSONL(path string) ([]store.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []store.Finding
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var f store.Finding
		if json.Unmarshal([]byte(line), &f) == nil {
			out = append(out, f)
		}
	}
	return out, sc.Err()
}

// index раскладывает находки по стабильному ключу (первое вхождение побеждает —
// данные store уже дедуплицированы, это подстраховка на случай повторов в снимке).
func index(fs []store.Finding) map[string]store.Finding {
	m := make(map[string]store.Finding, len(fs))
	for _, f := range fs {
		k := key(f)
		if _, ok := m[k]; !ok {
			m[k] = f
		}
	}
	return m
}

// key — стабильный идентификатор находки между прогонами. store.makeID берёт SHA1
// от lowercased "type|target|title"; та же тройка однозначно задаёт находку, поэтому
// используем готовый ID, а при его отсутствии — исходную тройку (identity тот же,
// что у makeID). Это позволяет сопоставлять и находки из store (с ID), и собранные
// вручную (без ID), не завязываясь на приватную makeID.
func key(f store.Finding) string {
	if f.ID != "" {
		return f.ID
	}
	return strings.ToLower(f.Type + "|" + f.Target + "|" + f.Title)
}

// sortFindings упорядочивает находки по убыванию важности, затем по цели и заголовку.
func sortFindings(fs []store.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank[fs[i].Severity] != sevRank[fs[j].Severity] {
			return sevRank[fs[i].Severity] > sevRank[fs[j].Severity]
		}
		if fs[i].Target != fs[j].Target {
			return fs[i].Target < fs[j].Target
		}
		return fs[i].Title < fs[j].Title
	})
}
