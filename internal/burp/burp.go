// Package burp — интеграция с Burp Suite. Делает две вещи:
//
//  1. Зеркалирование (Burp Community и Pro): трафик внешних тулов pentkit идёт
//     через Proxy-листенер Burp (HTTP_PROXY выставляется в runner), поэтому всё,
//     что трогает пайплайн, автоматически попадает в HTTP history / Site map Burp.
//     Дополнительно модуль «прогревает» карту сайта — отправляет каждый живой
//     in-scope URL через Burp, так что цель появляется в Burp сразу после запуска.
//
//  2. Активный скан (ТОЛЬКО Burp Professional): через REST API запускает скан по
//     in-scope URL и импортирует найденные issues в находки pentkit.
//
// Всё строго по scope: наружу (в Burp и на цели) уходят только хосты, прошедшие
// scope.InScope — эту страховку модуль не ослабляет.
package burp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pentkit/internal/config"
	"pentkit/internal/event"
	"pentkit/internal/scope"
	"pentkit/internal/store"
)

const (
	defaultProxy = "127.0.0.1:8080" // стандартный Proxy-листенер Burp
	maxPrime     = 60               // сколько URL максимум «прогреть» в карту сайта Burp
	scanPoll     = 10 * time.Second // период опроса статуса активного скана
	scanMaxWait  = 4 * time.Minute  // не ждём полный скан — он долгий и продолжается в Burp
)

// Run выполняет интеграцию с Burp по списку живых URL (из recon/crawl).
func Run(ctx context.Context, cfg *config.Config, sc *scope.Scope, st *store.Store, ev event.Sink, urls []string) {
	proxy := cfg.Burp.Proxy
	if proxy == "" {
		proxy = defaultProxy
		cfg.Burp.Proxy = proxy // чтобы отчёт показал Burp-секцию с настройками по умолчанию
	}

	in := inScopeURLs(sc, urls)
	if len(in) == 0 {
		ev.Logln("  Burp: нет in-scope URL для зеркалирования")
		return
	}

	// 1) Прогрев карты сайта Burp — in-scope цели появляются в Burp сразу.
	if err := dial(proxy); err != nil {
		ev.Logf("  ! Burp Proxy недоступен (%s): %v — запусти Burp и включи Proxy-листенер\n", proxy, err)
	} else {
		primed := primeSitemap(ctx, proxy, in)
		ev.Logf("  Burp: в карту сайта отправлено %d/%d in-scope URL (proxy %s)\n", primed, len(in), proxy)
		st.Add(store.Finding{Target: proxy, Type: store.TypeHTTP, Severity: store.SevInfo,
			Title:  "Burp Suite: трафик зеркалируется",
			Detail: fmt.Sprintf("в HTTP history / Site map Burp отправлено %d in-scope URL; тулы пайплайна идут через Burp Proxy", primed),
			Tool:   "burp", Tags: []string{"burp"}})
	}

	// 2) Активный скан — только Burp Pro (задан api_url).
	if cfg.Burp.APIURL != "" {
		scanViaAPI(ctx, cfg, st, ev, in)
	} else {
		ev.Logln("  Burp: REST API не задан (burp.api_url) — активный скан пропущен (нужен Burp Pro)")
	}
}

// inScopeURLs оставляет только URL, чей хост в скоупе (дедуп).
func inScopeURLs(sc *scope.Scope, urls []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range urls {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" {
			continue
		}
		if !sc.InScope(pu.Hostname()) || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// dial проверяет, что Proxy-листенер Burp слушает.
func dial(hostport string) error {
	c, err := net.DialTimeout("tcp", hostport, 2*time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}

// primeSitemap отправляет каждый URL через Burp Proxy, чтобы цель попала в Site map.
func primeSitemap(ctx context.Context, proxy string, urls []string) int {
	purl, err := url.Parse("http://" + proxy)
	if err != nil {
		return 0
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(purl),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Burp переподписывает TLS своим CA
		},
	}
	n := 0
	for i, u := range urls {
		if i >= maxPrime {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "pentkit")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		n++
	}
	return n
}

// scanIssue — issue из Burp Scanner (REST API).
type scanIssue struct {
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Origin      string `json:"origin"`
	Path        string `json:"path"`
	Description string `json:"description"`
}

// scanViaAPI запускает активный скан через REST API Burp Pro и импортирует issues.
func scanViaAPI(ctx context.Context, cfg *config.Config, st *store.Store, ev event.Sink, urls []string) {
	base := strings.TrimRight(cfg.Burp.APIURL, "/")
	if cfg.Burp.APIKey != "" {
		base += "/" + cfg.Burp.APIKey
	}
	base += "/v0.1"

	client := &http.Client{Timeout: 15 * time.Second}

	// Запуск скана: POST /scan {"urls": [...]}.
	body, _ := json.Marshal(map[string]any{"urls": urls})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/scan", strings.NewReader(string(body)))
	if err != nil {
		ev.Logf("  ! Burp API: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		ev.Logf("  ! Burp API недоступен (%s): %v — проверь Settings → Suite → REST API\n", cfg.Burp.APIURL, err)
		return
	}
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || loc == "" {
		ev.Logf("  ! Burp API: скан не запущен (HTTP %d) — нужен Burp Professional с включённым REST API\n", resp.StatusCode)
		return
	}
	task := loc
	if i := strings.LastIndex(loc, "/scan/"); i >= 0 {
		task = loc[i+len("/scan/"):]
	}
	task = strings.Trim(task, "/")
	ev.Logf("  Burp Pro: активный скан запущен (task %s) по %d in-scope URL\n", task, len(urls))

	// Опрос результатов (ограниченно — полный активный скан долгий, идёт в Burp).
	deadline := time.Now().Add(scanMaxWait)
	imported := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		status, issues := fetchScan(ctx, client, base+"/scan/"+task)
		for _, is := range issues {
			key := is.Severity + "|" + is.Origin + is.Path + "|" + is.Name
			if imported[key] {
				continue
			}
			imported[key] = true
			st.Add(store.Finding{
				Target:   is.Origin + is.Path,
				Type:     store.TypeVuln,
				Severity: mapSev(is.Severity),
				Title:    "Burp Scanner: " + is.Name,
				Detail:   firstSentence(is.Description),
				Evidence: "confidence: " + is.Confidence,
				Tool:     "burp",
				Tags:     []string{"burp", "scanner", "requires-review"},
			})
		}
		if status == "succeeded" || status == "failed" || time.Now().After(deadline) {
			ev.Logf("  Burp Pro: импортировано issues %d (статус скана: %s)\n", len(imported), nz(status))
			if status != "succeeded" && status != "failed" {
				ev.Logln("  Burp Pro: активный скан продолжается в Burp — добери оставшиеся issues и экспорт в Dashboard")
			}
			return
		}
		if !sleep(ctx, scanPoll) {
			return
		}
	}
}

// fetchScan тянет статус скана и его issues.
func fetchScan(ctx context.Context, client *http.Client, u string) (string, []scanIssue) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil
	}
	defer resp.Body.Close()
	var data struct {
		ScanStatus  string `json:"scan_status"`
		IssueEvents []struct {
			Issue scanIssue `json:"issue"`
		} `json:"issue_events"`
	}
	if json.NewDecoder(resp.Body).Decode(&data) != nil {
		return "", nil
	}
	issues := make([]scanIssue, 0, len(data.IssueEvents))
	for _, e := range data.IssueEvents {
		issues = append(issues, e.Issue)
	}
	return data.ScanStatus, issues
}

// mapSev переводит severity Burp в уровень pentkit.
func mapSev(s string) store.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return store.SevHigh
	case "medium":
		return store.SevMedium
	case "low":
		return store.SevLow
	default:
		return store.SevInfo
	}
}

// firstSentence обрезает описание Burp до первого предложения (issues многословны).
func firstSentence(s string) string {
	s = strings.TrimSpace(stripTags(s))
	if i := strings.Index(s, ". "); i >= 0 && i < 200 {
		return s[:i+1]
	}
	if len(s) > 200 {
		return strings.TrimSpace(s[:200]) + "…"
	}
	return s
}

// stripTags убирает HTML-теги из описания issue (Burp отдаёт описание в HTML).
func stripTags(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '<':
			in = true
		case r == '>':
			in = false
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func nz(s string) string {
	if s == "" {
		return "неизвестен"
	}
	return s
}

// sleep ждёт d или отмены ctx. Возвращает false, если ctx отменён.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
