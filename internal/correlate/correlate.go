// Package correlate строит из плоского списка находок цепочки атак (attack paths).
//
// Пайплайн собирает находки десятками разрозненных тулов и складывает их в один
// список. Но реальный impact обычно даёт не одна находка, а их связка: открытый
// /.git → исходники → хардкод-креды → валидный вход → уязвимость за авторизацией.
// Этот модуль связывает находки одного хоста/организации в последовательность по
// стадиям kill-chain (вход → учётки → доступ → эксплуатация) и выдаёт только
// многостадийные цепочки — то, что показывает путь компрометации, а не свалку.
//
// Детерминированно, без внешних зависимостей; работает только с уже собранными
// данными store — ничего в сеть не ходит.
package correlate

import (
	"net"
	"net/url"
	"sort"
	"strings"

	"pentkit/internal/store"
)

// Phase — стадия цепочки атаки. Порядок значений = порядок в kill-chain.
type Phase int

const (
	PhEntry   Phase = iota // точка входа: открытые файлы/пути, origin за WAF, API-поверхность
	PhCreds                // доступ к учёткам: секреты в JS, .git/.env, утечки OSINT, хэши AD
	PhAccess               // получение доступа: обход 401/403, слабый JWT, нет rate-limit
	PhExploit              // эксплуатация: инъекции, известные CVE, smuggling, CORS
)

// phaseOrder задаёт порядок вывода шагов в цепочке.
var phaseOrder = []Phase{PhEntry, PhCreds, PhAccess, PhExploit}

var phaseName = map[Phase]string{
	PhEntry:   "Вход",
	PhCreds:   "Учётки",
	PhAccess:  "Доступ",
	PhExploit: "Эксплуатация",
}

// PhaseName — человекочитаемое имя стадии (для отчёта/лога).
func PhaseName(p Phase) string { return phaseName[p] }

// sevRank — вес важности для сортировки и скоринга (свой, т.к. в store он приватный).
var sevRank = map[store.Severity]int{
	store.SevCritical: 5, store.SevHigh: 4, store.SevMedium: 3, store.SevLow: 2, store.SevInfo: 1,
}

// Step — один шаг цепочки: репрезентативная находка стадии + сколько ещё похожих.
type Step struct {
	Phase Phase
	F     store.Finding
	More  int // ещё находок той же стадии на этом хосте (кроме показанной)
}

// Chain — цепочка атаки по одному хосту (упорядоченные шаги по стадиям).
type Chain struct {
	Host   string
	Steps  []Step
	MaxSev store.Severity
	Impact bool // цепочка дотягивает до RCE/дампа/компрометации
	Score  int
}

// Narrative — цепочка одной строкой: «Вход: … → Учётки: … → Эксплуатация: …».
func (c Chain) Narrative() string {
	parts := make([]string, 0, len(c.Steps))
	for _, s := range c.Steps {
		parts = append(parts, phaseName[s.Phase]+": "+s.F.Title)
	}
	return strings.Join(parts, " → ")
}

// Build анализирует находки и возвращает многостадийные цепочки атак,
// отсортированные по значимости (убывание). Одностадийные хосты не возвращаются —
// ценность именно в связывании находок между собой.
func Build(findings []store.Finding) []Chain {
	buckets := map[string]map[Phase][]store.Finding{} // host -> phase -> находки
	credsByDomain := map[string][]store.Finding{}     // регистр. домен -> находки-учётки

	for _, f := range findings {
		ph, ok := classify(f)
		if !ok {
			continue
		}
		h := hostOf(f.Target)
		if h == "" {
			continue
		}
		if buckets[h] == nil {
			buckets[h] = map[Phase][]store.Finding{}
		}
		buckets[h][ph] = append(buckets[h][ph], f)
		if ph == PhCreds {
			d := registrable(h)
			credsByDomain[d] = append(credsByDomain[d], f)
		}
	}

	hosts := make([]string, 0, len(buckets))
	for h := range buckets {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts) // детерминированный обход

	var chains []Chain
	for _, h := range hosts {
		ph := buckets[h]
		// Доклеиваем учётки той же организации, найденные на другом хосте, если на
		// этом хосте уже есть другая стадия — креды с www усиливают цепочку на api.
		if len(ph[PhCreds]) == 0 && hasOtherPhase(ph, PhCreds) {
			if ext := credsByDomain[registrable(h)]; len(ext) > 0 {
				ph[PhCreds] = append(ph[PhCreds], ext...)
			}
		}
		if countPhases(ph) < 2 {
			continue // одна стадия — это не цепочка
		}
		c := Chain{Host: h}
		for _, p := range phaseOrder {
			fs := ph[p]
			if len(fs) == 0 {
				continue
			}
			sort.SliceStable(fs, func(i, j int) bool {
				return sevRank[fs[i].Severity] > sevRank[fs[j].Severity]
			})
			top := fs[0]
			c.Steps = append(c.Steps, Step{Phase: p, F: top, More: len(fs) - 1})
			if sevRank[top.Severity] > sevRank[c.MaxSev] {
				c.MaxSev = top.Severity
			}
			if isImpact(top) {
				c.Impact = true
			}
			c.Score += sevRank[top.Severity]
		}
		c.Score += len(c.Steps) * 2 // чем длиннее цепочка, тем выше приоритет
		if c.Impact {
			c.Score += 5
		}
		chains = append(chains, c)
	}

	sort.SliceStable(chains, func(i, j int) bool {
		if chains[i].Score != chains[j].Score {
			return chains[i].Score > chains[j].Score
		}
		return chains[i].Host < chains[j].Host
	})
	return chains
}

// classify относит находку к стадии kill-chain. ok=false — находка не участвует
// в цепочках (чистая разведка: поддомены, порты, заголовки и т.п.).
func classify(f store.Finding) (Phase, bool) {
	switch f.Type {
	case store.TypeExposure:
		// .git/.env/.git-credentials/бэкапы ведут к кредам; actuator/phpinfo/swagger — вход.
		if hasAnyTag(f, "source-leak", "secret-leak", "config-leak", "vcs-exposure") {
			return PhCreds, true
		}
		return PhEntry, true
	case store.TypeDir, store.TypeOrigin, store.TypeAPI:
		return PhEntry, true
	case store.TypeSecret, store.TypeLeak:
		return PhCreds, true
	case store.TypeBypass, store.TypeJWT, store.TypeAuth:
		return PhAccess, true
	case store.TypeVuln, store.TypeInjection, store.TypeSmuggle, store.TypeCORS:
		return PhExploit, true
	case store.TypeAD:
		if hasAnyKeyword(f, "hash", "as-rep", "asrep", "kerberoast", "credential", "пароль", "password", "admin") {
			return PhCreds, true
		}
		return PhEntry, true
	}
	return 0, false
}

// impactKW — признаки того, что находка даёт реальный impact (RCE/дамп/захват).
var impactKW = []string{
	"rce", "remote code", "command inj", "command execution", "code exec",
	"sql-инъекц", "sqli", "инъекц", "дамп", "takeover", "захват",
	"domain admin", "доменного админ", "kerberoast", "as-rep", "pass-the-hash", "exfil",
}

// isImpact — цепочка с такой находкой считается дотянувшей до импакта.
func isImpact(f store.Finding) bool {
	if f.Severity == store.SevCritical {
		return true
	}
	hay := strings.ToLower(f.Title + " " + f.Detail + " " + strings.Join(f.Tags, " "))
	for _, k := range impactKW {
		if strings.Contains(hay, k) {
			return true
		}
	}
	return false
}

func hasAnyTag(f store.Finding, tags ...string) bool {
	for _, t := range f.Tags {
		tl := strings.ToLower(t)
		for _, want := range tags {
			if strings.Contains(tl, want) {
				return true
			}
		}
	}
	return false
}

func hasAnyKeyword(f store.Finding, kws ...string) bool {
	hay := strings.ToLower(f.Title + " " + f.Detail + " " + strings.Join(f.Tags, " "))
	for _, k := range kws {
		if strings.Contains(hay, k) {
			return true
		}
	}
	return false
}

func hasOtherPhase(ph map[Phase][]store.Finding, except Phase) bool {
	for p, fs := range ph {
		if p != except && len(fs) > 0 {
			return true
		}
	}
	return false
}

func countPhases(ph map[Phase][]store.Finding) int {
	n := 0
	for _, fs := range ph {
		if len(fs) > 0 {
			n++
		}
	}
	return n
}

// hostOf извлекает хост из target находки: URL, host:port, голый host или email.
func hostOf(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	// email (OSINT/leak) — берём домен после последней @.
	if !strings.Contains(t, "://") {
		if i := strings.LastIndex(t, "@"); i >= 0 {
			t = t[i+1:]
		}
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			t = u.Host
		}
	} else if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	return strings.ToLower(strings.Trim(t, "."))
}

// registrable — грубый «регистрируемый домен» (последние две метки). Для IP —
// сам IP. Нужен лишь для связи учёток между хостами одной организации.
func registrable(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return host
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	return strings.Join(labels[len(labels)-2:], ".")
}
