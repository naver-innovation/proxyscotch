package libproxy

// [wasl] 돌려주는 응답 헤더에서 로그인 쿠키와 토큰의 값을 가린다.
//
// 본문은 마스킹 서비스가 가리지만(mask.go) 헤더는 이 프로세스 안에서 가린다. 그래서 마스킹 서비스가 꺼져 있거나 답하지 않아도,
// 이 호출의 본문을 가리는지와 관계없이 모든 호출에 적용된다. 호출자나 설정으로 끄는 길은 없다. 웹 경로와 CLI · CI 경로(/cli)가 같다.
//   - Set-Cookie: 쿠키의 이름과 속성은 두고 값만 *** 로 바꾼다. 빈 값(쿠키를 지우는 응답)은 그대로 둔다. 알려진 속성이 아닌 조각은
//     값의 일부일 수 있어 가린다. 되돌아온 Cookie 헤더는 쿠키마다 값을 가린다.
//   - 토큰을 싣는 헤더(isSecretHeader): 값을 가린다. "Bearer <값>" 처럼 인증 방식이 앞에 있으면 방식은 남긴다.
//     토큰의 종류 · 만료 · 개수를 알리는 헤더(X-Token-Type, X-RateLimit-Remaining-Tokens 등)와 다음 쪽 표시(X-Next-Page-Token)는 그대로다.
//   - 그 밖의 헤더: 값에 든 주소의 query · fragment 에서 token · code · session 류의 값(isSecretParam), 주소의 userinfo, JWT 를 가린다.
//     다른 주소를 값으로 품은 파라미터(redirect_uri=https%3A%2F%2F...)는 그 안의 주소도 본다. 해당하는 것이 없으면 값은 바이트까지 그대로다.
//   - 대상에 닿지 못했을 때의 오류 문구에는 리다이렉트된 주소(Location 의 값)가 실리므로 같은 규칙으로 가린다(upstreamErrorText).

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

const headerMask = "***"

var (
	// 주소의 query · fragment 파라미터. 앞 글자(? & #), 이름, 값으로 나눈다. 값은 따옴표 · 공백 · 꺾쇠(Link 헤더)에서 끝난다.
	urlParam = regexp.MustCompile(`([?&#])([^=?&#\s"'<>]+)=([^&#\s"'<>]+)`)
	// 경로에 붙는 세션(/path;jsessionid=...)
	urlPathSession = regexp.MustCompile(`(?i)(;jsessionid=)[^?#;/&\s"'<>]+`)
	urlUserinfo    = regexp.MustCompile(`(://)[^/?#@\s"'<>]+@`)
	jwtValue       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	authScheme     = regexp.MustCompile(`(?i)^(bearer|basic|digest|token|negotiate|dpop)\s+`)
	// 한 줄로 이어 붙인 Set-Cookie 의 경계(", 이름="). Expires 의 쉼표 뒤에는 이름= 이 오지 않는다.
	foldedCookie = regexp.MustCompile(`,\s*[!#$%&'*+.^_|~0-9A-Za-z-]+=`)

	cookieAttributes = map[string]bool{"path": true, "domain": true, "expires": true, "max-age": true, "httponly": true,
		"secure": true, "samesite": true, "partitioned": true, "priority": true, "version": true}

	// 이름의 낱말이 이 글자로 끝나면(accesstoken, phpsessid) 비밀 값이다
	secretWordSuffixes = []string{"token", "secret", "password", "passwd", "jwt", "apikey", "authorization", "sessionid", "sessid", "csrf", "xsrf"}
	// 이름의 마지막 낱말이 이것이면 값이 아니라 값에 관한 설명이다(token_type, X-Token-Expires-In, X-CSRF-Header)
	descriptiveWords = wordSet("type expires expire expiry expiration in at ttl timeout count limit remaining reset used usage length status valid header param parameter name issued version age")
	// token 과 함께 쓰이면 로그인 토큰이 아니라 목록의 다음 쪽 표시다
	pagingWords = wordSet("page next prev previous continuation cursor sync")
	// 파라미터 이름 전체가 이것이면 비밀 값이다. code · sig 같은 짧은 이름은 countryCode 같은 평범한 이름과 섞이지 않게 완전 일치로 본다
	secretParams = wordSet("code sig signature auth otp pwd ticket samlresponse")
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

// hasSecretName 은 헤더와 파라미터에 함께 쓰는 이름 규칙이다.
func hasSecretName(words []string) bool {
	if len(words) == 0 || descriptiveWords[words[len(words)-1]] {
		return false
	}
	secret, token, paging := false, false, false
	for i, w := range words {
		if w == "session" || w == "sid" || (w == "key" && i > 0 && (words[i-1] == "api" || words[i-1] == "access" || words[i-1] == "secret")) {
			secret = true
		}
		for _, s := range secretWordSuffixes {
			if strings.HasSuffix(w, s) {
				if s == "token" {
					token = true
				} else {
					secret = true
				}
			}
		}
		paging = paging || pagingWords[w] || w == "pagetoken" || w == "nexttoken"
	}
	return secret || (token && !paging)
}

func isSecretHeader(name string) bool {
	name = strings.ToLower(name)
	// CORS 헤더는 헤더 이름의 목록이나 true 를 싣는다
	if strings.HasPrefix(name, "access-control-") {
		return false
	}
	return name == "x-auth" || hasSecretName(nameWords(name))
}

func isSecretParam(name string) bool {
	if n, err := url.QueryUnescape(name); err == nil {
		name = n
	}
	words := nameWords(name)
	if len(words) == 0 {
		return false
	}
	if len(words) == 2 && words[1] == "code" && (words[0] == "auth" || words[0] == "authorization") {
		return true
	}
	return secretParams[strings.ToLower(name)] || hasSecretName(words) || words[len(words)-1] == "signature"
}

// maskSecretHeaders 는 돌려줄 headers(headerToArray 결과, 소문자 이름)의 값을 그 자리에서 가린다.
func maskSecretHeaders(headers map[string]string) {
	for name, value := range headers {
		if masked := maskHeaderValue(name, value); masked != value {
			headers[name] = masked
		}
	}
}

func maskHeaderValue(name, value string) string {
	switch strings.ToLower(name) {
	case "set-cookie", "set-cookie2":
		return maskSetCookie(value)
	case "cookie":
		parts := strings.Split(value, ";")
		for i, p := range parts {
			parts[i] = maskCookiePair(p)
		}
		return strings.Join(parts, ";")
	}
	if strings.TrimSpace(value) == "" {
		return value
	}
	if isSecretHeader(name) {
		return authScheme.FindString(value) + headerMask
	}
	return maskSecretText(value, 0)
}

// maskSetCookie 는 Set-Cookie 한 줄에서 쿠키 값만 가린다. 속성은 글자까지 그대로 둔다.
func maskSetCookie(value string) string {
	pair, attrs, found := strings.Cut(value, ";")
	pair = maskCookiePair(pair)
	if !found {
		return pair
	}
	rest := ""
	if loc := foldedCookie.FindStringIndex(attrs); loc != nil {
		attrs, rest = attrs[:loc[0]], ","+maskSetCookie(attrs[loc[0]+1:])
	}
	parts := strings.Split(attrs, ";")
	for i, p := range parts {
		name, _, _ := strings.Cut(p, "=")
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" && !cookieAttributes[name] {
			parts[i] = " " + headerMask
		}
	}
	return pair + ";" + strings.Join(parts, ";") + rest
}

// maskCookiePair 는 "이름=값" 의 값을 가린다. 값이 비었으면 그대로 두고, 이름이 없으면(= 가 없음) 전체가 값이다.
func maskCookiePair(pair string) string {
	name, v, found := strings.Cut(pair, "=")
	if !found {
		if strings.TrimSpace(pair) == "" {
			return pair
		}
		return pair[:len(pair)-len(strings.TrimLeft(pair, " \t"))] + headerMask
	}
	if v = strings.TrimSpace(v); v == "" || v == `""` {
		return pair
	}
	return name + "=" + headerMask
}

// maskSecretText 는 글에 든 주소의 비밀 파라미터 · 세션 · userinfo 와 JWT 를 가린다. depth 는 주소 안의 주소를 본 깊이다.
func maskSecretText(s string, depth int) string {
	if strings.Contains(s, "eyJ") {
		s = jwtValue.ReplaceAllString(s, headerMask)
	}
	if strings.Contains(s, "://") {
		s = urlUserinfo.ReplaceAllString(s, "${1}"+headerMask+"@")
	}
	if strings.Contains(s, ";") {
		s = urlPathSession.ReplaceAllString(s, "${1}"+headerMask)
	}
	if !strings.Contains(s, "=") || !strings.ContainsAny(s, "?&#") {
		return s
	}
	return urlParam.ReplaceAllStringFunc(s, func(m string) string {
		g := urlParam.FindStringSubmatch(m)
		if isSecretParam(g[2]) {
			return g[1] + g[2] + "=" + headerMask
		}
		if depth < 3 && strings.Contains(g[3], "?") {
			if masked := maskSecretText(g[3], depth+1); masked != g[3] {
				return g[1] + g[2] + "=" + masked
			}
		}
		if depth < 3 && strings.Contains(g[3], "%") {
			if inner, err := url.QueryUnescape(g[3]); err == nil {
				if masked := maskSecretText(inner, depth+1); masked != inner {
					return g[1] + g[2] + "=" + url.QueryEscape(masked)
				}
			}
		}
		return m
	})
}

// upstreamErrorText 는 client.Do 오류를 호출자에게 돌려줄 문구로 바꾼다. *url.Error 의 URL 은 리다이렉트를 따라간 뒤의 주소,
// 곧 대상이 Location 으로 보낸 값일 수 있어 가린다.
func upstreamErrorText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = &url.Error{Op: ue.Op, URL: ue.URL, Err: upstreamCause(ue.Err)}
	}
	return maskSecretText(err.Error(), 0)
}

// upstreamCause 는 해석하지 못한 응답 헤더를 통째로 인용하는 오류에서 원인만 남긴다. 서버 로그(logErr)에도 쓴다.
func upstreamCause(err error) error {
	switch cause := err.Error(); {
	case strings.Contains(cause, "failed to parse Location header"):
		return errors.New("failed to parse Location header")
	case strings.Contains(cause, "malformed MIME header"):
		return errors.New("malformed response header")
	}
	return err
}

// maskedHeaders 는 대상 응답 헤더를 돌려줄 꼴로 바꾸고 가린다. 호출자에게 돌려주는 헤더는 모두 이 함수를 거친다.
func maskedHeaders(h http.Header) map[string]string {
	headers := headerToArray(h)
	maskSecretHeaders(headers)
	return headers
}
