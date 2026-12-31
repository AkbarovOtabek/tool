// Package engine — единый оркестратор пайплайна. Используется и CLI, и веб-UI.
// Разведка выполняется всегда (основа для остальных этапов); прочие модули
// включаются через Options.
package engine

import (
	"context"
	"net"
	"sort"
	"strings"

	"pentkit/internal/ad"
	"pentkit/internal/analyze"
	"pentkit/internal/apisec"
	"pentkit/internal/brute"
	"pentkit/internal/burp"
	"pentkit/internal/cloudflare"
	"pentkit/internal/config"
	"pentkit/internal/correlate"
	"pentkit/internal/crack"
	"pentkit/internal/crawl"
	"pentkit/internal/event"
	"pentkit/internal/exploit"
	"pentkit/internal/exposure"
	"pentkit/internal/extra"
	"pentkit/internal/leaks"
	"pentkit/internal/notify"
	"pentkit/internal/recon"
	"pentkit/internal/report"
	"pentkit/internal/rundiff"
	"pentkit/internal/runner"
	"pentkit/internal/scope"
	"pentkit/internal/secrets"
	"pentkit/internal/smuggle"
	"pentkit/internal/store"
	"pentkit/internal/vuln"
	"pentkit/internal/web"
)

// Options включает/выключает модули сканирования.
type Options struct {
	Cloudflare  bool // поиск и подтверждение origin за Cloudflare
	Crawl       bool // katana + gau
	Fingerprint bool // whatweb + wafw00f (технологии/CMS/WAF)
	OSINT       bool // theHarvester (почты/хосты)
	Vuln        bool // nuclei
	Secrets     bool // поиск утечек ключей/токенов в JS
	Exposure    bool // открытые .git/.env/actuator/swagger/бэкапы (с валидацией тела)
	JWT         bool // анализ JWT: alg:none, слабый секрет, RS256→HS256, нет exp
	APIDisco    bool // дискавери API-эндпоинтов (kiterunner)
	Bypass      bool // обход 401/403 (broken access control)
	AuthTest    bool // активная проверка rate-limit на auth-эндпоинтах (осознанно)
	Leaks       bool // OSINT по базам утечек LeakIX/IntelX (нужны ключи)
	Smuggle     bool // HTTP request smuggling (CL.TE/TE.CL) — рискованно, осознанно
	BruteDNS    bool // активный перебор поддоменов (puredns + massdns)
	AD          bool // разведка Active Directory (netexec/kerbrute/impacket) — внутренняя работа
	Notify      bool // уведомления о крит/high находках (Telegram/Slack/Discord)
	Web         bool // ffuf/arjun/dalfox + аудит заголовков
	SQLi        bool // активные инъекции: sqlmap + nuclei -dast (агрессивно)
	WordPress   bool // wpscan
	TLS         bool // testssl
	Nikto       bool // nikto
	Takeover    bool // subdomain takeover
	Screenshots bool // gowitness
	Nmap        bool // nmap -sV + NSE vuln
	Burp        bool // зеркалирование трафика в Burp Suite + активный скан (Pro)
	Exploit     bool // searchsploit + Metasploit .rc (без автозапуска)
	MsfCheck    bool // Metasploit check (неинтрузивное подтверждение)
	Hydra       bool // онлайн-брут логинов ssh/ftp/telnet (hydra) — активно, по согласию
	Crack       bool // офлайн-крекинг найденных хэшей (john) — локально, безопасно
	Verify      bool // перепроверка срабатываний nuclei
	Auto        bool // умный режим: сам включает модули по установленным тулам и находкам recon
}

// AllOn возвращает профиль «всё включено» (кроме агрессивных SQL-инъекций —
// их включают осознанно, чтобы не повредить данные клиента).
func AllOn() Options {
	return Options{
		Cloudflare: true, Crawl: true, Fingerprint: true, OSINT: true,
		Vuln: true, Secrets: true, Exposure: true, JWT: true, APIDisco: true, Bypass: true,
		Leaks: true, Notify: true, Web: true, WordPress: true,
		TLS: true, Nikto: true, Takeover: true, Screenshots: true,
		Nmap: true, Exploit: true, MsfCheck: true, Verify: true,
	}
}

const (
	maxTLSHosts = 10
	maxNiktoURL = 10
)

// Run выполняет пайплайн и генерирует отчёт. Возвращает путь к HTML-отчёту.
func Run(ctx context.Context, cfg *config.Config, sc *scope.Scope, rn *runner.Runner, st *store.Store, ev event.Sink, opts Options) (string, error) {
	ev.Stage("Разведка")
	rec, err := recon.Run(ctx, cfg, sc, rn, st, ev)
	if err != nil {
		return "", err
	}

	urls := rec.URLs()
	hosts := hostnames(rec)

	// Авто-режим: после разведки сами решаем, какие модули включить — по тому, какие
	// тулы установлены и что нашёл recon (технологии, WAF, открытые 401/403, CMS…).
	// Явно заданный агрессив (SQLi/brute/smuggling) и Burp переносим в план.
	if opts.Auto {
		aggressive := opts.SQLi || opts.Smuggle || opts.AuthTest || opts.Hydra
		keepBurp := opts.Burp
		opts = autoPlan(cfg, rn, rec, aggressive)
		opts.Burp = opts.Burp || keepBurp
		if sum := autoSummary(opts); sum != "" {
			ev.Logf("🤖 авто-план (по тулам и находкам): %s\n", sum)
		} else {
			ev.Logln("🤖 авто-план: подходящих установленных тулов не найдено — только базовая разведка")
		}
	}

	if opts.BruteDNS {
		ev.Stage("Брут поддоменов (puredns)")
		for _, h := range analyze.BruteSubdomains(ctx, cfg, sc, rn, st, ev, st.Dir(), sc.Domains()) {
			if !contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}

	if opts.Crawl {
		ev.Stage("Краулинг и веб-архивы")
		extraURLs := crawl.Run(ctx, cfg, sc, rn, st, ev, urls)
		urls = mergeURLs(urls, extraURLs)
	}

	if opts.Burp {
		// Зеркалируем in-scope URL в Burp (Site map / HTTP history) и, если задан
		// REST API (Pro), запускаем активный скан. Трафик остальных тулов уже идёт
		// через Burp Proxy (HTTP_PROXY выставлен в runner до пайплайна).
		ev.Stage("Burp Suite (зеркалирование + скан)")
		burp.Run(ctx, cfg, sc, st, ev, urls)
	}

	// Сортировка URL по типам инъекций (gf) + сбор JS. Делаем один раз — дальше
	// кандидаты переиспользуют и secrets, и web-тесты, и DAST.
	var cand crawl.Candidates
	if opts.Secrets || opts.Web || opts.SQLi {
		cand = crawl.Triage(ctx, rn, st, ev, urls)
	}

	if opts.Secrets {
		ev.Stage("Утечки секретов в JS")
		secrets.Run(ctx, rn, st, ev, cand.JS)
	}

	if opts.Exposure {
		ev.Stage("Открытые файлы/интерфейсы (.git/.env/actuator/swagger)")
		exposure.Run(ctx, rn, st, ev, urls)
	}

	if opts.JWT {
		ev.Stage("JWT (alg:none / слабый секрет / RS256→HS256)")
		apisec.JWT(ctx, rn, st, ev, urls)
	}

	if opts.APIDisco {
		ev.Stage("Дискавери API (kiterunner)")
		apisec.Kiterunner(ctx, rn, st, ev, urls)
	}

	if opts.Bypass {
		ev.Stage("Обход 401/403 (broken access control)")
		apisec.BypassForbidden(ctx, rn, st, ev, forbiddenURLs(rec))
	}

	if opts.AuthTest {
		ev.Stage("Rate-limit на auth-эндпоинтах")
		apisec.AuthRateLimit(ctx, rn, st, ev, urls)
	}

	if opts.Smuggle {
		ev.Stage("HTTP request smuggling (CL.TE/TE.CL)")
		smuggle.Run(ctx, rn, st, ev, urls)
	}

	if opts.Fingerprint {
		ev.Stage("Отпечаток (whatweb/wafw00f)")
		analyze.Fingerprint(ctx, rn, st, ev, rec.URLs())
	}

	if opts.OSINT {
		ev.Stage("OSINT (theHarvester)")
		analyze.OSINT(ctx, rn, st, ev, sc.Domains())
	}

	if opts.Leaks {
		ev.Stage("Утечки (LeakIX / IntelX)")
		leaks.Run(ctx, cfg, st, ev, sc.Domains())
	}

	if opts.Cloudflare {
		ev.Stage("Cloudflare / поиск origin")
		cloudflare.Run(ctx, cfg, sc, rn, st, ev, rec.Subdomains)
	}

	if opts.WordPress {
		ev.Stage("WordPress (wpscan)")
		analyze.WordPress(ctx, rn, st, ev, wordpressURLs(rec))
	}

	if opts.Takeover {
		ev.Stage("Subdomain takeover")
		extra.Takeover(ctx, rn, st, ev, rec.Subdomains)
	}

	if opts.Vuln {
		ev.Stage("Уязвимости (nuclei)")
		vuln.Run(ctx, cfg, rn, st, ev, urls, opts.Verify)
	}

	var nmapXML string
	var products, cves []string
	if opts.Nmap {
		ev.Stage("nmap (версии сервисов + NSE vuln)")
		tgt := hosts
		if len(tgt) == 0 {
			tgt = sc.Domains()
		}
		nmapXML, products, cves = exploit.Nmap(ctx, cfg, rn, st, ev, tgt)
	}

	if opts.Exploit {
		ev.Stage("Эксплойты (searchsploit + Metasploit .rc)")
		terms := append(products, exploit.ProductsFromStore(st)...)
		exploit.Searchsploit(ctx, rn, st, ev, terms)
		exploit.MetasploitScript(st, ev, cfg.Engagement.Name, nmapXML, cves)
	}

	if opts.MsfCheck {
		ev.Stage("Metasploit check (неинтрузивное подтверждение)")
		tgt := hosts
		if len(tgt) == 0 {
			tgt = sc.Domains()
		}
		exploit.MsfCheck(ctx, rn, st, ev, tgt, cves)
	}

	if opts.Hydra {
		ev.Stage("Онлайн-брут логинов (hydra)")
		brute.Hydra(ctx, cfg, sc, rn, st, ev)
	}

	if opts.TLS {
		ev.Stage("TLS (testssl)")
		extra.TLS(ctx, rn, st, ev, hosts, maxTLSHosts)
	}

	if opts.Nikto {
		ev.Stage("Веб-сервер (nikto)")
		extra.Nikto(ctx, rn, st, ev, rec.URLs(), maxNiktoURL)
	}

	if opts.Web {
		ev.Stage("Веб-тестирование")
		web.Run(ctx, cfg, rn, st, ev, webTargets(rec), opts.SQLi)
		// Прицельный XSS по всем параметризованным URL-кандидатам (gf xss).
		web.DalfoxPipe(ctx, rn, st, ev, cand.XSS)
		// CRLF-инъекции по параметризованным URL (crlfuzz, если установлен).
		web.CRLFuzz(ctx, rn, st, ev, injectionURLs(cand))
		// Отражение параметров (Gxss) и открытые редиректы (oralyzer).
		web.Gxss(ctx, rn, st, ev, cand.XSS)
		web.Oralyzer(ctx, rn, st, ev, cand.Redirect)
		if opts.SQLi {
			// Активный DAST-фаззинг по реальным точкам входа, а не по главным страницам.
			web.DASTOnURLs(ctx, rn, st, ev, injectionURLs(cand))
			// x8 — скрытые параметры, ghauri — SQLi-движок, commix — command injection.
			web.X8(ctx, cfg, rn, st, ev, injectionURLs(cand))
			web.Ghauri(ctx, rn, st, ev, cand.SQLi)
			web.Commix(ctx, rn, st, ev, cand.RCE)
		}
	}

	if opts.Screenshots {
		ev.Stage("Скриншоты")
		extra.Screenshots(ctx, cfg, rn, st, ev, rec.URLs())
	}

	if opts.AD {
		ev.Stage("Active Directory (внутренняя разведка)")
		ad.Run(ctx, cfg, rn, st, ev)
	}

	if opts.Crack {
		ev.Stage("Крекинг хэшей (john)")
		crack.Run(ctx, cfg, rn, st, ev)
	}

	ev.Stage("Корреляция (цепочки атак)")
	if chains := correlate.Build(st.All()); len(chains) > 0 {
		ev.Logf("🔗 выстроено цепочек атак: %d (связанные находки → путь компрометации)\n", len(chains))
		impact := 0
		for _, c := range chains {
			if c.Impact {
				impact++
			}
		}
		if impact > 0 {
			ev.Logf("   из них доходят до импакта (RCE/дамп/захват): %d\n", impact)
		}
	} else {
		ev.Logln("🔗 многостадийных цепочек атак не выявлено")
	}

	// Сравнение с прошлым прогоном (diff): новое / исправлено / всё ещё открыто.
	// Прошлый снимок читаем ДО сохранения текущего — иначе «прошлым» станет текущий.
	ev.Stage("Сравнение с прошлым прогоном")
	prevRun, _ := rundiff.LoadPrevious(st.Dir())
	if diff := rundiff.Build(prevRun, st.All()); diff.HadPrev {
		ev.Logf("📊 с прошлого прогона: новых %d, исправлено %d, всё ещё открыто %d\n",
			len(diff.New), len(diff.Fixed), len(diff.Open))
	} else {
		ev.Logln("📊 прошлых прогонов не найдено — это первый прогон (diff появится со следующего)")
	}

	ev.Stage("Отчёт")
	reportPath, err := report.Generate(cfg, st)

	// Снимок текущего прогона для сравнения в следующий раз — ПОСЛЕ отчёта, чтобы и
	// стадия выше, и сам отчёт успели прочитать прошлый снимок как «прошлый прогон».
	if _, serr := rundiff.Snapshot(st.Dir(), st.All()); serr != nil {
		ev.Logf("⚠ не удалось сохранить снимок прогона: %v\n", serr)
	}

	if opts.Notify {
		ev.Stage("Уведомления")
		notify.Run(ctx, cfg, st, ev)
	}
	return reportPath, err
}

// autoPlan строит адаптивный набор модулей для режима «Авто»: модуль включается,
// только если (а) для него есть установленный тул и (б) есть релевантные цели или
// признаки в результатах recon. Агрессивные проверки (SQLi, brute, smuggling,
// rate-limit) остаются выключенными, пока их явно не разрешит aggressive.
func autoPlan(cfg *config.Config, rn *runner.Runner, rec *recon.Result, aggressive bool) Options {
	has := rn.Has
	o := Options{Auto: true}

	// Разведка/анализ — по наличию тулов (встроенные модули идут всегда).
	o.Fingerprint = has("whatweb") || has("wafw00f")
	o.OSINT = has("theHarvester")
	o.Crawl = has("katana") || has("gau") || has("waybackurls")
	o.Secrets = o.Crawl // секреты ищем в JS, собранном краулингом
	o.Exposure = true   // встроенно, без внешних тулов
	o.JWT = true        // встроенно (+ jwt_tool, если есть)
	o.APIDisco = has("kr")
	o.Vuln = has("nuclei")
	o.Verify = o.Vuln
	o.Web = has("ffuf") || has("feroxbuster") || has("dalfox")
	o.TLS = has("testssl")
	o.Nikto = has("nikto")
	o.Screenshots = has("gowitness")
	o.Nmap = has("nmap")
	o.Exploit = has("searchsploit")
	o.MsfCheck = has("msfconsole")
	o.Crack = has("john") // офлайн-крекинг — локально, безопасно
	o.Notify = true       // notify.Run сам промолчит, если каналы не заданы

	// Ситуативные — только когда recon/конфиг дают повод.
	if len(forbiddenURLs(rec)) > 0 {
		o.Bypass = true // есть 401/403 — есть что обходить
	}
	if len(rec.Subdomains) > 0 {
		o.Takeover = has("nuclei") || has("subzy")
	}
	if hasTech(rec, "wordpress") {
		o.WordPress = has("wpscan")
	}
	if hasTech(rec, "cloudflare") {
		o.Cloudflare = true // за Cloudflare — ищем origin
	}
	if has("puredns") && has("massdns") && len(rec.Subdomains) > 0 {
		o.BruteDNS = true // активный перебор поддоменов — возвращает только живые
	}
	if cfg.Keys.LeakIX != "" || cfg.Keys.IntelX != "" {
		o.Leaks = true // есть ключи баз утечек
	}
	if cfg.AD.Domain != "" && (has("nxc") || has("kerbrute")) {
		o.AD = true // настроена внутренняя цель Active Directory
	}

	// Агрессивные проверки — только если пользователь явно разрешил.
	if aggressive {
		if has("sqlmap") {
			o.SQLi = true
			o.Web = true
		}
		o.Hydra = has("hydra")
		o.Smuggle = true
		o.AuthTest = true
	}
	return o
}

// hasTech сообщает, встречается ли substr в технологиях/сервере живых HTTP-сервисов.
func hasTech(rec *recon.Result, substr string) bool {
	substr = strings.ToLower(substr)
	for _, s := range rec.HTTP {
		for _, t := range s.Tech {
			if strings.Contains(strings.ToLower(t), substr) {
				return true
			}
		}
		if strings.Contains(strings.ToLower(s.Server), substr) {
			return true
		}
	}
	return false
}

// autoSummary — список включённых авто-планом модулей (для журнала).
func autoSummary(o Options) string {
	mods := []struct {
		on bool
		n  string
	}{
		{o.Cloudflare, "cloudflare"}, {o.Fingerprint, "fingerprint"}, {o.OSINT, "osint"},
		{o.Crawl, "crawl"}, {o.Secrets, "secrets"}, {o.Exposure, "exposure"}, {o.JWT, "jwt"},
		{o.APIDisco, "api"}, {o.Bypass, "bypass"}, {o.Leaks, "leaks"}, {o.BruteDNS, "brutedns"},
		{o.Vuln, "vuln"}, {o.Nmap, "nmap"}, {o.Exploit, "exploit"}, {o.MsfCheck, "msf-check"},
		{o.Web, "web"}, {o.SQLi, "sqli"}, {o.WordPress, "wordpress"}, {o.TLS, "tls"},
		{o.Nikto, "nikto"}, {o.Takeover, "takeover"}, {o.Screenshots, "screenshots"},
		{o.Hydra, "hydra"}, {o.Crack, "crack"}, {o.AD, "ad"}, {o.Burp, "burp"},
	}
	var on []string
	for _, m := range mods {
		if m.on {
			on = append(on, m.n)
		}
	}
	return strings.Join(on, ", ")
}

// contains сообщает, есть ли s в списке.
func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func hostnames(rec *recon.Result) []string {
	set := map[string]bool{}
	for _, s := range rec.HTTP {
		// httpx отдаёт host как hostname[:port]; nmap и msf RHOSTS порт в хосте не
		// понимают (цель "example.com:443" не резолвится), поэтому срезаем порт.
		if h := hostNoPort(s.Host); h != "" {
			set[h] = true
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// hostNoPort убирает хвост :port у хоста (IPv6 в скобках и голый хост не трогает).
func hostNoPort(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// forbiddenURLs выбирает URL живых сервисов, вернувших 401/403 — кандидаты на обход.
func forbiddenURLs(rec *recon.Result) []string {
	var out []string
	for _, s := range rec.HTTP {
		if s.Status == 401 || s.Status == 403 {
			out = append(out, s.URL)
		}
	}
	return out
}

// wordpressURLs выбирает URL, где httpx определил WordPress.
func wordpressURLs(rec *recon.Result) []string {
	var out []string
	for _, s := range rec.HTTP {
		for _, t := range s.Tech {
			if strings.Contains(strings.ToLower(t), "wordpress") {
				out = append(out, s.URL)
				break
			}
		}
	}
	return out
}

func webTargets(rec *recon.Result) []web.Target {
	var t []web.Target
	for _, s := range rec.HTTP {
		t = append(t, web.Target{URL: s.URL, Status: s.Status})
	}
	return t
}

// injectionURLs объединяет все параметризованные кандидаты (gf) для DAST-фаззинга.
func injectionURLs(c crawl.Candidates) []string {
	set := map[string]bool{}
	for _, g := range [][]string{c.XSS, c.SQLi, c.SSRF, c.LFI, c.Redirect, c.RCE} {
		for _, u := range g {
			set[u] = true
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func mergeURLs(a, b []string) []string {
	set := map[string]bool{}
	for _, u := range a {
		set[u] = true
	}
	for _, u := range b {
		set[u] = true
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}
