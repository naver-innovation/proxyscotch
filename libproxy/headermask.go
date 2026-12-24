package libproxy

// [wasl] 돌려주는 응답 헤더에서 로그인 쿠키와 토큰의 값을 가린다.
//
// 본문은 마스킹 서비스가 가리지만(mask.go) 헤더는 이 프로세스 안에서 가린다. 그래서 마스킹 서비스가 꺼져 있거나 답하지 않아도,
// 이 호출의 본문을 가리는지와 관계없이 모든 호출에 적용된다. 호출자나 설정으로 끄는 길은 없다. 웹 경로와 CLI · CI 경로(/cli)가 같다.
//   - Set-Cookie: 쿠키의 이름과 속성은 두고 값만 *** 로 바꾼다. 빈 값(쿠키를 지우는 응답)은 그대로 둔다. 속성은 이름이 알려진 것이고
//     값이 그 속성의 꼴일 때만 둔다. 되돌아온 Cookie 헤더는 쿠키마다 값을 가린다.
//   - 토큰을 싣는 헤더(secretHeaderKind): 값을 가린다. "Bearer <값>" 처럼 인증 방식이 앞에 있으면 방식은 남긴다.
//   - 그 밖의 헤더(maskSecretText): 값에 든 주소의 파라미터(secretParamKind), 주소의 userinfo, 글에 든 token=... 과 Bearer ..., JWT 와 JWE 를
//     가린다. % 로 인코딩한 안쪽 주소도 풀어서 보되, 가린 자리 말고는 바이트까지 그대로 둔다. ETag 는 보지 않는다.
//   - 이름이 걸려도 값이 1~3자리 숫자나 true · false 면 상태 코드나 표시라 그대로 둔다. OTP 와 비밀번호 류는 숫자도 가린다.
//   - 토큰의 종류 · 만료 · 개수를 알리는 이름과 다음 쪽 표시(page_token)는 가리지 않는다.
//   - 대상에 닿지 못했을 때의 오류 문구와 서버 로그의 주소(maskAuditURL)도 같은 규칙을 쓴다. 오류의 원인은 아는 문구만 내보낸다(upstreamCause).
//
// 헤더와 주소의 길이는 남이 정한다. 그래서 두 가지를 지킨다.
//   - 값의 길이에 비례하는 시간만 쓴다. 재귀나 되돌아 읽기를 두지 않는다. TestMaskTimeIsLinear 가 규칙이 보는 조각을 이어 만든 입력으로 확인한다.
//   - maxMaskBytes 를 넘는 값은 자세히 읽지 않고 통째로 가린다. 주소는 호스트만 남긴다(cutLongURL).

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	headerMask = "***"
	// 대상이 보내는 응답 헤더 전체의 상한. Go 의 기본값은 10MB 다. 브라우저와 curl 의 상한(수백 KB)보다 커서 보통의 응답은 걸리지 않는다
	maxResponseHeaderBytes = 1 << 20
	// 자세히 읽는 값 하나의 상한. 브라우저는 쿠키 하나를 4KB 까지만 받고, 흔한 서버와 클라이언트는 헤더 전체를 8~16KB 까지만 받는다
	maxMaskBytes = 16 << 10
	// 인증 전에 기록하는 주소의 상한. 누구나 보낼 수 있으므로 더 짧다. 브라우저와 서버가 두루 받는 주소의 길이가 2KB 쯤이다
	maxUnauthenticatedURLBytes = 2 << 10
	// 긴 주소에서 남기는 호스트의 상한. 호스트는 253자까지고 글자 하나의 퍼센트 표기는 12바이트까지라 보통의 호스트는 잘리지 않는다.
	// Go 가 연결할 때 지우는 글자(soft hyphen 등)를 채우면 이보다 길 수 있어, 풀어낸 호스트가 maxTargetHostBytes 를 넘으면 부르지 않는다.
	// 퍼센트 표기는 길이를 세 배까지만 늘리므로 실제로 부른 호스트는 기록에서 잘리지 않는다
	maxHostBytes       = 3 << 10
	maxTargetHostBytes = maxHostBytes / 3
	// 긴 주소에서 남기는 스킴의 상한
	maxSchemeBytes = 300
	// % 인코딩을 푸는 겹 수. 그보다 깊으면 안을 볼 수 없으므로 통째로 가린다
	maxDecodeDepth = 5
	// 풀어낸 공백을 나타내는 글자. 진짜 공백은 글에 든 주소의 끝이지만, 인코딩한 공백은 값의 일부다
	encodedSpace = '\x1f'
)

// targetTransport 는 대상 API 를 부르는 transport 다. 기본 transport(프록시 환경 변수, 자동 gzip)에서 헤더 상한만 줄인다.
var targetTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxResponseHeaderBytes = maxResponseHeaderBytes
	// 앞단 프록시가 CONNECT 에 200 이 아닌 답을 하면 Go 는 프록시가 보낸 문구만 오류로 준다. 대상의 답으로 읽히지 않게 누가 답했는지와
	// 상태 코드를 알리고, 프록시가 보낸 문구는 싣지 않는다
	t.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
		if r.StatusCode == http.StatusOK {
			return nil
		}
		return fmt.Errorf("proxy answered %d to CONNECT", r.StatusCode)
	}
	return t
}()

// ---- 이름 규칙

type secretKind int

const (
	notSecret   secretKind = iota
	secret                 // 1~3자리 숫자와 true · false 는 비밀 값이 아니다
	secretList             // tokens 처럼 여럿을 뜻하는 이름. 로그인을 뜻하는 낱말이 없으면 숫자뿐인 값은 개수다
	shortSecret            // OTP · 비밀번호 류. 짧은 숫자도 비밀 값이다
)

var (
	// 낱말에 이것이 들어 있으면 비밀 값이다(phpsessid, sessionid, cookies)
	secretParts = []string{"secret", "credential", "session", "sessid", "jwt", "bearer", "cookie", "authorization", "csrf", "xsrf",
		"samlresponse", "assertion", "verifier"}
	shortSecretParts = []string{"passw", "passcode", "passphrase"}
	// 앞에 이 낱말이 붙은 key 와 code 만 비밀 값이다. cache key, country code 와 섞이지 않게 한다
	secretKeyOwners  = strings.Fields("api access auth subscription function functions private master shared signing encryption")
	secretCodeOwners = strings.Fields("auth oob verification verify reset login signin device user activation confirmation recovery mfa sms email invite exchange")

	// 파라미터 이름 전체가 이것이면 비밀 값이다. 헤더에는 쓰지 않는다(X-Code: SUCCESS)
	secretParamNames = wordSet("code sig key")
	// 헤더(X- 는 뗀다)와 파라미터의 이름 전체가 이것이면 비밀 값이다
	secretNames      = wordSet("auth ticket authticket")
	shortSecretNames = wordSet("pwd pass pin")

	// 이름의 마지막 낱말이 이것이면 값이 아니라 값에 관한 설명이다(token_type, X-Token-Expires-In, X-Session-Duration)
	descriptiveWords = wordSet("type expires expire expiry expiration expired in at ttl timeout duration lifetime count limit remaining used usage length " +
		"cost balance status valid active enabled disabled required supported policy consent algorithm alg method header param parameter issued version age domain path")
	// token 과 함께 쓰이면 목록의 다음 쪽 표시다. 로그인 토큰임을 알리는 낱말(loginWords)이 함께 있으면 아니다
	pagingWords = wordSet("page next prev previous continuation cursor sync nextpage")
	loginWords  = wordSet("access auth refresh id login user api bot")
	// tokens 와 함께 쓰이면 개수다(max_tokens, X-RateLimit-Remaining-Tokens)
	quantityWords = wordSet("max min total limit remaining used usage count prompt completion input output reset ratelimit")
)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// nameWords 는 이름을 소문자 낱말로 나눈다: X-Access-Token, access_token, accessToken 이 모두 access, token 이다.
func nameWords(name string) []string {
	var b strings.Builder
	lower := false
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			r = ' '
		case unicode.IsUpper(r) && lower:
			b.WriteByte(' ')
		}
		lower = unicode.IsLower(r) || unicode.IsDigit(r)
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.Fields(b.String())
}

func containsAny(s string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// hasOwned 는 joined 에 owners 의 낱말이 바로 앞에 붙은 noun 이 있는지 본다. api keyword 의 key 는 key 가 아니다.
func hasOwned(joined string, owners []string, noun string) bool {
	if !strings.Contains(joined, noun) {
		return false
	}
	joined = strings.ReplaceAll(joined, "keyword", "")
	for _, o := range owners {
		if strings.Contains(joined, o+noun) {
			return true
		}
	}
	return false
}

// isDescriptive 는 이름이 비밀 값이 아니라 값에 관한 설명인지 본다. reset 과 name 은 password_reset, session_name 처럼
// 비밀 값의 이름에도 쓰이므로 token 과 key 에 붙을 때만 설명이다.
func isDescriptive(words []string) bool {
	last := words[len(words)-1]
	if last == "reset" || last == "name" {
		return containsAny(strings.Join(words, ""), []string{"token", "key"})
	}
	return descriptiveWords[last]
}

// nameKind 는 헤더 이름, 주소의 파라미터 이름, 글에 든 이름에 함께 쓰는 규칙이다.
func nameKind(words []string) secretKind {
	if len(words) == 0 || isDescriptive(words) {
		return notSecret
	}
	kind := notSecret
	for _, w := range words {
		if containsAny(w, shortSecretParts) || strings.HasPrefix(w, "otp") || strings.HasSuffix(w, "otp") { // otp1, totp. footprint 는 아니다
			return shortSecret
		}
		if containsAny(w, secretParts) || w == "sid" { // connect.sid
			kind = secret
		}
	}
	joined := strings.Join(words, "")
	if shortSecretNames[joined] || hasOwned(joined, secretCodeOwners, "code") {
		return shortSecret
	}
	if kind == secret || secretNames[joined] || hasOwned(joined, secretKeyOwners, "key") {
		return secret
	}
	return tokenKind(words)
}

// tokenKind 는 이름에 token 이 있고 그것이 다음 쪽 표시나 개수가 아닌지 본다.
func tokenKind(words []string) secretKind {
	token, plural, paging, login, quantity := false, false, false, false, false
	for _, w := range words {
		if i := strings.Index(w, "token"); i >= 0 && !strings.HasPrefix(w[i:], "tokeni") { // tokenizer
			token = true
			plural = plural || strings.HasSuffix(w, "tokens")
			w = w[:i] // accesstoken, pagetoken
		}
		paging = paging || pagingWords[w]
		login = login || loginWords[w]
		quantity = quantity || quantityWords[w]
	}
	switch {
	case !token, !login && (paging || plural && quantity):
		return notSecret
	case plural && (!login || quantity): // tokens=1500, X-User-Total-Tokens. X-Auth-Tokens 는 숫자여도 토큰이다
		return secretList
	}
	return secret
}

func secretHeaderKind(words []string) secretKind {
	// CORS 헤더(Access-Control-Allow-... )는 헤더 이름의 목록이나 true 를 싣는다
	if len(words) > 2 && words[0] == "access" && words[1] == "control" && (words[2] == "allow" || words[2] == "expose") {
		return notSecret
	}
	if len(words) > 1 && words[0] == "x" {
		words = words[1:]
	}
	return nameKind(words)
}

func secretParamKind(name string) secretKind {
	if strings.Contains(name, "%") {
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
	}
	words := nameWords(name)
	if kind := nameKind(words); kind != notSecret {
		return kind
	}
	if len(words) == 0 || isDescriptive(words) {
		return notSecret
	}
	// 주소의 서명은 그 주소를 쓸 권한이다. 응답 헤더의 서명은 검증용이라 두므로 파라미터에서만 본다
	joined := strings.Join(words, "")
	if secretParamNames[joined] || strings.Contains(joined, "signature") {
		return secret
	}
	return notSecret
}

// isSecretValue 는 이름이 kind 인 값이 가릴 값인지 본다. 빈 값, true · false · null, 1~3자리 숫자(shortSecret 이 아닐 때)는 두고 나머지는 가린다.
func isSecretValue(kind secretKind, value string) bool {
	if kind == notSecret {
		return false
	}
	value = strings.Trim(value, " \t\"'\\")
	digits := strings.Trim(value, "0123456789") == ""
	if kind == secretList && digits {
		return false
	}
	switch strings.ToLower(value) {
	case "", "true", "false", "null":
		return false
	}
	if kind == shortSecret || len(value) > 3 {
		return true
	}
	return !digits
}

// ---- 헤더

// maskedHeaders 는 대상 응답 헤더를 돌려줄 꼴로 바꾸고 가린다. 호출자에게 돌려주는 헤더는 모두 이 함수를 거친다.
func maskedHeaders(h http.Header) map[string]string {
	headers := headerToArray(h)
	for name, value := range headers {
		headers[name] = maskHeaderValue(name, value)
	}
	return headers
}

var authScheme = regexp.MustCompile(`(?i)^\s*(bearer|basic|digest|token|negotiate|dpop)\s+`)

func maskHeaderValue(name, value string) string {
	words := nameWords(name)
	// X-Set-Cookie 처럼 앞에 다른 낱말이 붙거나 "Set Cookie" 로 잘못 온 이름도 쿠키로 본다
	joined := strings.TrimSuffix(strings.Join(words, ""), "2")
	isURL := joined == "location" || joined == "contentlocation"
	if len(value) > maxMaskBytes && !isURL {
		return headerMask
	}
	switch {
	case strings.HasSuffix(joined, "cookie") && joined != "cookie" && joined != "setcookie" && !isSecretValue(secret, value):
		return value // X-No-Cookie: true
	case strings.HasSuffix(joined, "setcookie"):
		return maskSetCookie(value)
	case strings.HasSuffix(joined, "cookie"):
		parts := strings.Split(value, ";")
		for i, p := range parts {
			parts[i] = maskCookiePair(p)
		}
		return strings.Join(parts, ";")
	case joined == "etag":
		return value
	}
	if isSecretValue(secretHeaderKind(words), value) {
		return authScheme.FindString(value) + headerMask
	}
	return maskSecretText(value, isURL)
}

// ---- 쿠키

const (
	cookieDay   = `(?:mon|tue|wed|thu|fri|sat|sun)[a-z]{0,6}`
	cookieMonth = `(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}`
	cookieClock = `\d{1,2}:\d{2}:\d{2}`
	cookieZone  = `(?: ?(?:gmt|utc|z))?(?: ?[+-]\d{4})?`
)

var (
	// 날짜에는 쉼표가 들 수 있어 앞에서부터 날짜만큼을 읽는다: Wed, 21 Oct 2099 07:28:00 GMT / Thu Jan 01 1970 00:00:00 GMT+0000 / Thu Jan  1 00:00:00 1970 / 0
	cookieExpires = regexp.MustCompile(`(?i)^\s*"?(?:(?:` + cookieDay + `,? ?)?\d{1,2}[ -]` + cookieMonth + `[ -]\d{2,4} ` + cookieClock + cookieZone +
		`|` + cookieDay + ` ` + cookieMonth + ` {1,2}\d{1,2} (?:\d{4} ` + cookieClock + cookieZone + `|` + cookieClock + ` \d{4})|-?\d{1,13})?"?\s*`)

	cookieFlag = regexp.MustCompile(`^\s*$`)
	// 속성마다 값의 꼴. 꼴이 다르면 쿠키 값의 일부이거나 비밀 값을 품은 주소일 수 있어 가린다
	cookieAttributes = map[string]*regexp.Regexp{
		"httponly": cookieFlag, "secure": cookieFlag, "partitioned": cookieFlag, "discard": cookieFlag, "sameparty": cookieFlag,
		"expires":  cookieExpires,
		"path":     regexp.MustCompile(`^\s*(?:"?/[^?#="]*"?)?\s*$`),
		"domain":   regexp.MustCompile(`(?i)^\s*(?:\.?localhost|\.?[a-z0-9_-]+(?:\.[a-z0-9_-]+)+|\[[0-9a-f:.]+\])?\s*$`),
		"max-age":  regexp.MustCompile(`^\s*"?-?\d{1,13}"?\s*$`),
		"samesite": regexp.MustCompile(`(?i)^\s*(?:lax|strict|none|default)?\s*$`),
		"priority": regexp.MustCompile(`(?i)^\s*(?:low|medium|high)\s*$`),
		"version":  regexp.MustCompile(`^\s*"?\d"?\s*$`),
	}
)

// maskSetCookie 는 Set-Cookie 값에서 쿠키 값만 가린다. 한 줄에 쉼표로 이어 붙인 쿠키도 앞에서부터 한 번에 훑는다.
func maskSetCookie(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	pair, rest, more := strings.Cut(value, ";")
	b.WriteString(maskCookiePair(pair))
	for more {
		var segment string
		segment, rest, more = strings.Cut(rest, ";")
		b.WriteByte(';')
		writeCookieAttribute(&b, segment)
	}
	return b.String()
}

// writeCookieAttribute 는 세미콜론 사이의 한 조각을 쓴다. 조각은 속성 하나이고, 뒤에 쉼표로 다음 쿠키가 이어질 수 있다.
func writeCookieAttribute(b *strings.Builder, segment string) {
	if strings.TrimSpace(segment) == "" {
		b.WriteString(segment)
		return
	}
	nameEnd := strings.IndexAny(segment, "=,")
	if nameEnd < 0 {
		nameEnd = len(segment)
	}
	name := segment[:nameEnd]
	shape := cookieAttributes[strings.ToLower(strings.TrimSpace(name))]
	if shape == nil {
		b.WriteString(leadingSpace(segment) + headerMask)
		return
	}
	b.WriteString(name)
	rest := segment[nameEnd:]
	if strings.HasPrefix(rest, "=") {
		rest = rest[1:]
		b.WriteByte('=')
		end := 0
		if shape == cookieExpires {
			end = len(cookieExpires.FindString(rest))
		}
		if comma := strings.IndexByte(rest[end:], ','); comma >= 0 {
			end += comma
		} else {
			end = len(rest)
		}
		if v := rest[:end]; shape == cookieExpires && cookieExpires.FindString(v) == v || shape != cookieExpires && shape.MatchString(v) {
			b.WriteString(v)
		} else {
			b.WriteString(headerMask)
		}
		rest = rest[end:]
	}
	if rest != "" { // 쉼표와 다음 쿠키
		b.WriteByte(',')
		b.WriteString(maskCookiePair(rest[1:]))
	}
}

func leadingSpace(s string) string {
	return s[:len(s)-len(strings.TrimLeft(s, " \t"))]
}

// maskCookiePair 는 "이름=값" 의 값을 가린다. 값이 비었으면 그대로 두고, 이름이 없으면(= 가 없음) 전체가 값이다.
func maskCookiePair(pair string) string {
	name, v, found := strings.Cut(pair, "=")
	if !found {
		if strings.TrimSpace(pair) == "" {
			return pair
		}
		return leadingSpace(pair) + headerMask
	}
	if v = strings.TrimSpace(v); v == "" || v == `""` {
		return pair
	}
	return name + "=" + headerMask
}

// ---- 글과 주소

// span 은 가릴 구간 [start, end) 이다.
type span struct{ start, end int }

var (
	// JWT 는 세 조각, JWE 는 다섯 조각이고 JWE 의 둘째 조각은 빌 수 있다
	jwtValue    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){2,4}`)
	bearerValue = regexp.MustCompile(`(?i)\bbearer[\s\x1f+]+([A-Za-z0-9._~+/-]+=*)`)
	// token=값, "access_token":"값". 콜론은 이름에 따옴표가 있을 때만 본다("invalid token: expired" 는 글이다)
	tokenInText = regexp.MustCompile(`(?i)([a-z0-9_.-]*token[a-z0-9_-]*)(?:\\?["']?\s*=\s*|\\?["']\s*:\s*)`)
)

// maskSecretText 는 글이나 주소에서 비밀 값만 *** 로 바꾼다. 나머지는 바이트까지 그대로다.
// isURL 은 s 전체가 주소 하나라는 뜻이다. 그때는 공백과 따옴표도 값의 일부로 본다. maxMaskBytes 를 넘으면 통째로 가린다(주소는 호스트만 남긴다).
func maskSecretText(s string, isURL bool) string {
	if len(s) > maxMaskBytes {
		if !isURL {
			return headerMask
		}
		s = cutLongURL(s, maxMaskBytes)
	}
	return maskText(s, isURL)
}

// cutLongURL 은 limit 보다 긴 주소에서 스킴과 호스트만 남기고 나머지를 *** 로 바꾼다. 호스트를 알 수 없으면 전체가 *** 다.
func cutLongURL(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	scheme, start, end := hostRange(s)
	if start == end || scheme > maxSchemeBytes {
		return headerMask
	}
	userinfo := ""
	if scheme < start {
		userinfo = headerMask + "@"
	}
	host := s[start:end]
	if len(host) > maxHostBytes {
		host = host[:maxHostBytes] + headerMask
	}
	return s[:scheme] + userinfo + host + "/" + headerMask
}

// maskText 는 길이를 보지 않는 maskSecretText 다.
func maskText(s string, isURL bool) string {
	if !strings.ContainsAny(s, "=@%:. ") {
		return s
	}
	origin := ""
	if isURL {
		// 호스트와 포트는 규칙에 넣지 않는다. 호스트가 JWT 꼴이거나 token= 을 품어도 어디를 가리키는 주소인지는 남아야 한다
		if scheme, start, end := hostRange(s); start < end {
			userinfo := ""
			if scheme < start {
				userinfo = headerMask + "@"
			}
			origin, s = s[:scheme]+userinfo+s[start:end], s[end:]
		}
	}
	spans := secretSpans(s, isURL)
	// 인코딩을 한 겹씩 풀어 보며, 찾은 구간을 원래 위치로 옮긴다. pos[i] 는 풀어낸 글의 i 번째 글자가 s 에서 시작하는 자리다
	level, pos := s, []int(nil)
	for depth := 0; ; depth++ {
		next, nextPos, changed := decodeOnce(level, pos)
		if !changed {
			break
		}
		level, pos = next, nextPos
		found := secretSpans(level, isURL)
		if depth+1 == maxDecodeDepth {
			found = append(found, encodedSpans(level)...)
		}
		for _, f := range found {
			spans = append(spans, span{pos[f.start], pos[f.end]})
		}
		if depth+1 == maxDecodeDepth {
			break
		}
	}
	return origin + replaceSpans(s, spans)
}

var urlStart = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//`)

// hostRange 는 주소 s 에서 호스트와 포트가 있는 자리 [start, end) 와, 스킴이 끝나는 자리다. scheme 과 start 사이는 userinfo 다.
// 호스트가 없으면 start 와 end 가 같다.
func hostRange(s string) (scheme, start, end int) {
	scheme = len(urlStart.FindString(s))
	if scheme == 0 {
		return 0, 0, 0
	}
	end = len(s)
	if i := strings.IndexAny(s[scheme:], "/?#"); i >= 0 {
		end = scheme + i
	}
	if at := strings.LastIndexByte(s[scheme:end], '@'); at >= 0 {
		return scheme, scheme + at + 1, end
	}
	if hasBadPort(s[scheme:end]) && strings.Contains(s[end:], "@") {
		return 0, 0, 0 // user:a/b@host 의 앞부분은 비밀번호다. 이런 주소는 해석되지 않아 부르지도 않는다
	}
	return scheme, scheme, end
}

func replaceSpans(s string, spans []span) string {
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	done, open := 0, false // done 까지 썼다. open 이면 바로 앞이 가린 자리다
	for _, sp := range spans {
		if sp.start >= sp.end || sp.end <= done && open {
			continue
		}
		if !open || sp.start > done {
			b.WriteString(s[done:sp.start])
			b.WriteString(headerMask)
		}
		open = true
		if sp.end > done {
			done = sp.end
		}
	}
	b.WriteString(s[done:])
	return b.String()
}

func unhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func isEncoded(s string, i int) bool {
	return s[i] == '%' && i+2 < len(s) && unhex(s[i+1]) >= 0 && unhex(s[i+2]) >= 0
}

// decodeOnce 는 %XX 를 한 겹 푼다. 잘못된 % 는 그대로 두고 넘어간다. 풀 것이 없으면 changed 는 false 다.
func decodeOnce(s string, pos []int) (out string, outPos []int, changed bool) {
	first := strings.IndexByte(s, '%')
	for ; first >= 0 && first < len(s) && !isEncoded(s, first); first++ {
	}
	if first < 0 || first == len(s) {
		return "", nil, false
	}
	at := func(i int) int {
		if pos == nil {
			return i
		}
		return pos[i]
	}
	b := make([]byte, 0, len(s))
	outPos = make([]int, 0, len(s)+1)
	for i := 0; i < len(s); i++ {
		outPos = append(outPos, at(i))
		c := s[i]
		if isEncoded(s, i) {
			c = byte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			if isSpace(c) {
				c = encodedSpace
			}
			i += 2
		}
		b = append(b, c)
	}
	return string(b), append(outPos, at(len(s))), true
}

// encodedSpans 는 아직 풀리지 않은 %XX 가 든 토막이다.
func encodedSpans(s string) []span {
	var spans []span
	for start := 0; start < len(s); {
		end := start
		encoded := false
		for ; end < len(s) && !isSpace(s[end]) && !strings.ContainsRune(`?&#=/"'<>`, rune(s[end])); end++ {
			encoded = encoded || isEncoded(s, end)
		}
		if encoded {
			spans = append(spans, span{start, end})
		}
		start = end + 1
	}
	return spans
}

func isSpace(c byte) bool { return c == ' ' || '\t' <= c && c <= '\r' }

// isTextEnd 는 글에 든 주소나 값이 끝나는 글자다.
func isTextEnd(c byte) bool { return isSpace(c) || c == '"' || c == '\'' || c == '<' || c == '>' }

func secretSpans(s string, isURL bool) []span {
	var spans []span
	if strings.Contains(s, "eyJ") {
		for _, m := range jwtValue.FindAllStringIndex(s, -1) {
			spans = append(spans, span{m[0], m[1]})
		}
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		spans = append(spans, bearerSpans(s)...)
	}
	if strings.Contains(lower, "token") {
		spans = append(spans, tokenSpans(s, isURL)...)
	}
	if strings.Contains(s, "//") && strings.Contains(s, "@") {
		spans = append(spans, userinfoSpans(s)...)
	}
	if strings.Contains(s, "=") && strings.ContainsAny(s, "?&#;") {
		spans = append(spans, paramSpans(s, isURL)...)
	}
	return spans
}

// bearerSpans 는 "Bearer <값>" 의 값이다. 뒤에 = 가 이어지는 것(Bearer realm=...)과 소문자뿐인 짧은 낱말(bearer token)은 값이 아니다.
func bearerSpans(s string) []span {
	var spans []span
	for _, m := range bearerValue.FindAllStringSubmatchIndex(s, -1) {
		v := s[m[2]:m[3]]
		if strings.HasSuffix(v, "=") && m[3] < len(s) && !isSpace(s[m[3]]) && !strings.ContainsRune(",;&", rune(s[m[3]])) && !closesQuote(s, m[2], m[3]) {
			continue
		}
		if len(v) < 20 && strings.Trim(v, "abcdefghijklmnopqrstuvwxyz.-") == "" {
			continue
		}
		spans = append(spans, span{m[2], m[3]})
	}
	return spans
}

// closesQuote 는 end 의 따옴표가 값을 닫는 것인지 본다. realm="a" 는 = 뒤에 여는 따옴표가 오고, "Bearer abc=" 는 닫는 따옴표가 온다.
func closesQuote(s string, start, end int) bool {
	if s[end] != '"' && s[end] != '\'' {
		return false
	}
	return end+1 == len(s) || strings.ContainsRune(`,;}] `, rune(s[end+1]))
}

// tokenSpans 는 글에 든 token=값 과 "token":"값" 의 값이다.
func tokenSpans(s string, isURL bool) []span {
	var spans []span
	// 주소의 경로에서는 값이 / 에서 끝난다. 뒤의 경로까지 가리면 무엇을 불렀는지 남지 않는다
	pathEnd := 0
	if isURL {
		if pathEnd = strings.IndexAny(s, "?#"); pathEnd < 0 {
			pathEnd = len(s)
		}
	}
	done, slash := 0, -1 // slash 는 값의 시작 뒤에 처음 나오는 / 다. 앞으로만 옮긴다
	for _, m := range tokenInText.FindAllStringSubmatchIndex(s, -1) {
		if m[0] < done {
			continue
		}
		kind := nameKind(nameWords(s[m[2]:m[3]]))
		if kind == notSecret {
			continue
		}
		text := s
		if m[1] < pathEnd {
			if slash < m[1] {
				if slash = strings.IndexByte(s[m[1]:], '/'); slash >= 0 {
					slash += m[1]
				} else {
					slash = len(s)
				}
			}
			text = s[:slash] // 값의 끝을 / 너머에서 찾지 않는다. 찾고 나서 줄이면 token= 마다 남은 전체를 다시 읽는다
		}
		end := textValueEnd(text, m[1])
		if isSecretValue(kind, s[m[1]:end]) {
			spans = append(spans, valueSpan(s, m[1], end))
		}
		done = end
	}
	return spans
}

// textValueEnd 는 글에서 start 부터의 값이 끝나는 자리다. 따옴표나 괄호로 열면 그것이 닫히는 곳까지다.
func textValueEnd(s string, start int) int {
	if start == len(s) {
		return start
	}
	closing := ""
	switch c := s[start]; {
	case strings.HasPrefix(s[start:], `\"`):
		closing = `\"`
	case c == '"' || c == '\'':
		closing = string(c)
	case c == '[':
		closing = "]"
	case c == '{':
		closing = "}"
	}
	if closing != "" {
		if i := strings.Index(s[start+len(closing):], closing); i >= 0 {
			return start + len(closing) + i + len(closing)
		}
		return len(s)
	}
	end := start
	for end < len(s) && !isTextEnd(s[end]) && !strings.ContainsRune("&#,;}", rune(s[end])) {
		end++
	}
	return end
}

// valueSpan 은 값을 감싼 따옴표를 남기고 안쪽만 가리는 구간이다.
func valueSpan(s string, start, end int) span {
	for _, q := range []string{`\"`, `"`, `'`} {
		if end-start >= 2*len(q) && strings.HasPrefix(s[start:end], q) && strings.HasSuffix(s[start:end], q) {
			return span{start + len(q), end - len(q)}
		}
	}
	return span{start, end}
}

// userinfoSpans 는 //사용자:비밀번호@호스트 의 @ 앞이다. 인코딩하지 않은 @ 가 비밀번호에 들어 있을 수 있어 호스트 바로 앞의 @ 까지 본다.
func userinfoSpans(s string) []span {
	var spans []span
	for start := 0; start < len(s); {
		end := start
		for end < len(s) && !isTextEnd(s[end]) && s[end] != '?' && s[end] != '#' {
			end++
		}
		run := s[start:end]
		lastAt := strings.LastIndexByte(run, '@')
		for p := 0; lastAt >= 0 && p < lastAt; {
			i := strings.Index(run[p:], "//")
			if i < 0 {
				break
			}
			p += i
			// 경로 안의 // 는 주소의 시작이 아니다
			atStart := p == 0 || strings.ContainsRune(":=,(&", rune(run[p-1]))
			p += 2
			authority := run[p:]
			if j := strings.IndexByte(authority, '/'); j >= 0 {
				authority = authority[:j]
			}
			if atStart {
				if at := strings.LastIndexByte(authority, '@'); at >= 0 {
					spans = append(spans, span{start + p, start + p + at})
				} else if lastAt > p && hasBadPort(authority) {
					// user:a/b@host 처럼 비밀번호에 / 가 있다. 콜론 뒤가 포트가 아니므로 호스트가 아니다
					spans = append(spans, span{start + p, start + lastAt})
					break
				}
			}
			p += len(authority)
		}
		start = end + 1
	}
	return spans
}

func hasBadPort(authority string) bool {
	i := strings.LastIndexByte(authority, ':')
	return i >= 0 && !strings.HasSuffix(authority, "]") && strings.Trim(authority[i+1:], "0123456789") != ""
}

// paramSpans 는 주소의 query · fragment 파라미터와 경로에 붙는 파라미터(;jsessionid=...)의 값이다.
// 앞에서부터 한 번 훑는다. 비밀 값이 아닌 파라미터는 값 안쪽도 이어서 본다(?next=/cb?code=..., ?next=code=...).
func paramSpans(s string, isURL bool) []span {
	var spans []span
	isEnd := func(c byte) bool { return !isURL && isTextEnd(c) }
	inQuery := false
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '?' || c == '#':
			inQuery = true
		case c == '&':
			inQuery = true // 폼처럼 실린 값(expires=1&session=...)
		case c == ';' || c == '=' && inQuery:
		default:
			if isEnd(c) {
				inQuery = false
			}
			i++
			continue
		}
		nameEnd := i + 1
		for nameEnd < len(s) && !isEnd(s[nameEnd]) && !strings.ContainsRune("=?&#;", rune(s[nameEnd])) {
			nameEnd++
		}
		if nameEnd == len(s) || s[nameEnd] != '=' || nameEnd == i+1 {
			// = 가 이어지면(token==값) 한 글자만 나아간다
			if i++; nameEnd > i {
				i = nameEnd
			}
			continue
		}
		name := s[i+1 : nameEnd]
		var kind secretKind
		if inQuery {
			kind = secretParamKind(name)
		} else {
			// 경로와 헤더의 ; 파라미터. code 나 key 같은 짧은 이름은 여기서는 평범한 이름이다
			kind = nameKind(nameWords(name))
		}
		if kind == notSecret {
			i = nameEnd
			continue
		}
		start := nameEnd + 1
		end := start
		if !isURL && start < len(s) && (s[start] == '"' || s[start] == '\'') {
			end = textValueEnd(s, start)
		} else {
			for end < len(s) && !isEnd(s[end]) && s[end] != '&' && s[end] != '#' && (inQuery || !strings.ContainsRune("/?;", rune(s[end]))) {
				end++
			}
			// 글에서 값 뒤에 붙은 문장 부호는 값이 아니다
			for !isURL && end > start && (s[end-1] == ',' || s[end-1] == ';') {
				end--
			}
		}
		if isSecretValue(kind, s[start:end]) {
			spans = append(spans, valueSpan(s, start, end))
		}
		i = end
	}
	return spans
}

// ---- 오류 문구

// upstreamErrorText 는 client.Do 오류를 호출자에게 돌려줄 문구로 바꾼다. *url.Error 의 URL 은 리다이렉트를 따라간 뒤의 주소,
// 곧 대상이 Location 으로 보낸 값일 수 있어 가린다.
func upstreamErrorText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return (&url.Error{Op: ue.Op, URL: maskSecretText(ue.URL, true), Err: upstreamCause(ue.Err)}).Error()
	}
	return upstreamCause(err).Error()
}

var (
	// 그대로 내보내도 되는 원인. 대상이 보낸 글을 인용하지 않는다
	safeCause = regexp.MustCompile(`^(?:` + strings.Join([]string{
		`(?:unexpected )?EOF`,
		`context (?:canceled|deadline exceeded)(?: \(Client\.Timeout[A-Za-z ]*\))?`,
		`stopped after \d+ redirects`,
		`unsupported protocol scheme "[a-z0-9+.-]{0,20}"`,
		`http: no Host in request URL`,
		`http: server gave HTTP response to HTTPS client`,
		`http: server closed idle connection`,
		`net/http: TLS handshake timeout`,
		`net/http: timeout awaiting response headers`,
		`net/http: request canceled[a-z ]*(?: \(Client\.Timeout[A-Za-z ]*\))?`,
		`net/http: server response headers exceeded \d+ bytes; aborted`,
		`net/http: invalid header field (?:value for )?"[A-Za-z0-9_-]{1,64}"`,
		`proxy answered \d{3} to CONNECT`,
		`read limit of \d+ bytes exhausted`,
		`connection error: [A-Z_0-9]+`,
		`stream error: stream ID \d+; [A-Z_0-9]+(?:; received from peer)?`,
		`missing '\]' in host`,
	}, "|") + `)$`)
	// 뒤에 받은 글을 인용하는 원인. 이 문구까지만 내보낸다
	quotingCauses = []string{"failed to parse Location header", "malformed MIME header", "malformed HTTP response", "malformed HTTP status code",
		"malformed HTTP version", "bad Content-Length", "multiple Content-Length headers", "unsupported transfer encoding", "malformed chunked encoding",
		"too many transfer encodings", "invalid header field", "server sent GOAWAY", "response header list larger than advertised limit", "invalid method", "http2: client connection lost", "missing Location header", "Client.Timeout exceeded",
		"invalid port", "invalid userinfo", "invalid URL escape", "invalid character", "invalid control character in URL", "missing protocol scheme",
		"first path segment in URL cannot contain colon"}
	errUnknownCause = errors.New("connection or protocol error")
)

// upstreamCause 는 오류의 원인에서 아는 문구만 남긴다. Go 의 HTTP 오류는 해석하지 못한 응답을 인용하므로 모르는 문구는 내보내지 않는다.
// 서버 로그(logErr)에도 쓴다.
func upstreamCause(err error) error {
	if err == nil {
		return nil
	}
	var op *net.OpError
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &op):
		if op.Op == "proxyconnect" {
			return errors.New("proxyconnect " + op.Net + ": " + upstreamCause(op.Err).Error())
		}
		return op // 주소와 운영체제의 오류
	case errors.As(err, &dns):
		return dns
	case errors.As(err, &cert):
		return cert
	}
	cause := err.Error()
	const broken = "net/http: HTTP/1.x transport connection broken: "
	if strings.HasPrefix(cause, broken) {
		return errors.New(broken + upstreamCause(errors.New(cause[len(broken):])).Error())
	}
	if cause == "connection error: PROTOCOL_ERROR" {
		// HTTP/2 는 헤더가 상한을 크게 넘으면 이렇게만 알린다. 깨진 frame 에서도 같은 오류가 난다
		return fmt.Errorf("%s (for example, response headers over %d bytes)", cause, maxResponseHeaderBytes)
	}
	if safeCause.MatchString(cause) {
		return err
	}
	for _, q := range quotingCauses {
		if strings.Contains(cause, q) {
			return errors.New(q)
		}
	}
	if strings.HasPrefix(cause, "tls: ") && !strings.ContainsAny(cause, `"=`) {
		return err
	}
	return errUnknownCause
}

// standardLogFilter 는 Go 표준 로그에서 대상이 보낸 글을 뺀다. net/http 는 요청하지 않은 응답을 받으면 그 내용을 표준 로그에 인용한다.
type standardLogFilter struct{ w io.Writer }

func (f standardLogFilter) Write(p []byte) (int, error) {
	const quoting = "Unsolicited response received on idle HTTP channel"
	if i := strings.Index(string(p), quoting); i >= 0 {
		if _, err := io.WriteString(f.w, string(p[:i])+quoting+"\n"); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return f.w.Write(p)
}
