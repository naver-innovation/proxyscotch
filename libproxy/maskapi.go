package libproxy

// [wasl] 마스킹 서비스에 이 응답을 준 API 가 무엇인지 알린다(요청 헤더 X-PII-API).
//
// 마스킹 서비스의 프로필 listed 는 API 마다의 칸 목록에 있는 칸만 두고 나머지를 모두 가린다. 목록을 찾으려면 어느 API 의 응답인지
// 알아야 한다. 다른 프로필은 이 헤더를 읽지 않는다.
//   - 값은 "<메서드> <쿼리 없는 http(s) URL>" 이다(예: GET https://api.shop.example/v1/users/123). 리다이렉트를 따라갔으면
//     마지막에 실제로 답한 요청의 것이다. 쿼리, fragment, 사용자 정보(user:pass@)는 넣지 않는다.
//   - 호출자가 요청 JSON 의 headers 에 X-PII-API 를 넣어도 이 값은 바뀌지 않는다. 마스킹 요청은 따로 만들고(newMaskRequest),
//     호출자의 헤더는 대상 API 로만 간다.
//   - 마스킹 서비스는 꼴이 틀린 헤더를 400 invalid_api 로 거절하고, 그러면 호출이 "Masking failed" 로 끝난다. 그래서 받지 않을 꼴이거나
//     너무 길면 헤더를 보내지 않는다. 헤더가 없으면 listed 는 모르는 API 로 보고 모두 가린다.
//   - 대상 서버가 주소와 다른 API 로 처리할 수 있는 요청이면 보내지 않는다. 이름이 틀리면 다른 API 의 목록으로 값을 남길 수 있고,
//     이름이 없으면 모두 가리므로 없는 쪽이 안전하다. 널리 쓰는 헤더(maskAPIOverrideHeaders)와 쿼리 · 폼의 _method 만 본다.
//     모두 막는 것은 아니다: 서버가 스스로 정한 이름과 JSON 본문의 _method(Laravel 등), 여기서 푸는 것과 다른 표기로 적은 _method 는 모른다.
//   - 경로 하나에서 쿼리나 본문으로 작업을 고르는 API(?action=, ?r=user/view, ?rest_route=/, GraphQL, JSON-RPC 등)는 작업이 달라도
//     이름이 같다. 이런 API 는 칸 목록에 넣지 않거나, 넣으려면 모든 작업의 응답에서 두어도 되는 칸만 적어야 한다.
//   - 경로에는 사람의 번호가 들어 있을 수 있다. 값은 마스킹 서비스로만 보내고 로그, Audit 줄, 오류 문구, 응답에 쓰지 않는다.

import (
	"encoding/hex"
	"mime"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
)

const (
	maskAPIHeader = "X-PII-API"
	// maskAPIMaxBytes 를 넘는 값은 보내지 않는다. 마스킹 서비스는 헤더 전체를 64KiB 까지 받지만, 앞에 프록시가 있으면 흔히 한 줄을
	// 8KiB 까지만 받는다. 넘으면 431 등으로 실패하므로 그보다 넉넉히 낮게 둔다.
	maskAPIMaxBytes = 4096
)

// 마스킹 서비스가 받는 메서드와 호스트의 꼴이다. 호스트의 대소문자는 마스킹 서비스가 맞춘다.
// IPv6 주소, ASCII 가 아닌 호스트, 끝이 점이거나 포트가 빈 호스트는 받지 않는다.
var (
	maskAPIMethod = regexp.MustCompile(`^[A-Z]{3,10}$`)
	maskAPIHost   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)
)

// maskAPIOverrideHeaders 는 대상 서버가 메서드, 경로, 호스트를 주소와 다르게 읽게 하는 데 널리 쓰는 요청 헤더다. 이름은 "_" 를 "-" 로 바꾼
// 소문자다 - CGI 류의 서버(PHP, WSGI, Rack)는 둘을 같은 이름으로 읽는다.
// 게이트가 스스로 붙이는 X-Forwarded-For · Via · User-Agent 와 Go 가 붙이는 Referer · Accept-Encoding 은 여기 없어야 한다.
// X-Forwarded-Proto · X-Forwarded-Port 는 어느 API 인지를 바꾸는 데 쓰지 않으므로 뺐다.
var maskAPIOverrideHeaders = map[string]bool{
	// 메서드: Express method-override, Rack, Symfony, Yii, ASP.NET Core, grpc-gateway. 뒤의 것은 프록시가 원래 메서드를 넘기는 이름과 그 비슷한 이름이다
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true, "x-forwarded-method": true, "x-original-method": true,
	"x-method": true, "x-envoy-original-method": true,
	// 경로: IIS URL Rewrite 를 따르는 Symfony(옛 판) · Yii, ingress-nginx, Traefik, Spring, ASP.NET Core
	"x-original-url": true, "x-original-uri": true, "x-rewrite-url": true, "x-forwarded-uri": true, "x-forwarded-path": true, "x-forwarded-prefix": true,
	"x-original-path": true, "x-envoy-original-path": true,
	// 호스트: Spring, Symfony, Rails, Werkzeug, ASP.NET Core, Yii. 끝의 셋은 Host 헤더 공격을 다루는 글이 드는 이름이다
	"forwarded": true, "x-forwarded-host": true, "x-original-host": true, "x-forwarded-server": true, "x-host": true, "x-http-host-override": true,
}

// maskAPIOverridden 은 대상 서버가 r 을 주소와 다른 API 로 처리할 수 있는지 본다. data 와 form 은 maskAPI 와 같다.
func maskAPIOverridden(r *http.Request, data string, form *multipart.Form) bool {
	// Go 는 Header 의 Host 를 보내지 않고 r.Host, 비어 있으면 주소의 호스트를 보낸다. 게이트는 r.Host 를 정하지 않는다.
	if r.Host != "" && !strings.EqualFold(r.Host, r.URL.Host) {
		return true
	}
	for k := range r.Header {
		if maskAPIOverrideHeaders[strings.ReplaceAll(strings.ToLower(k), "_", "-")] {
			return true
		}
	}
	if mayNameMethod(r.URL.RawQuery) {
		return true
	}
	// 폼의 _method 는 POST 에서만 읽는다. 리다이렉트로 GET 이 됐으면 폼은 가지 않았다.
	if r.Method != http.MethodPost {
		return false
	}
	if form != nil {
		return formMayNameMethod(form)
	}
	return bodyMayNameMethod(r.Header, data)
}

var (
	// maskAPINotForm 은 대상 서버가 폼으로 읽지 않는다고 보는 본문 타입이다.
	maskAPINotForm = regexp.MustCompile(`^((image|audio|video)/.*|(application|text)/(.*\+(json|xml|yaml)|json|xml|yaml|x-yaml)|text/(plain|csv)|` +
		`application/(x-ndjson|graphql|octet-stream|pdf|zip|((x-|vnd\.google\.)?protobuf|grpc.*)))$`)
	// maskAPIFormCharset 은 ASCII 글자를 그대로 두는 charset 이다. UTF-16 같은 것이면 서버가 읽는 글자가 여기서 보는 것과 다르다.
	maskAPIFormCharset = regexp.MustCompile(`(?i)^(|utf-?8|us-ascii|iso-8859-[0-9]+|windows-125[0-9]|euc-kr)$`)
	// maskAPIEncodedWord 는 이름을 base64 등으로 숨길 수 있는 표기다(=?utf-8?B?...?=).
	maskAPIEncodedWord = regexp.MustCompile(`=\?[^?\s]+\?[BbQq]\?`)
)

// bodyMayNameMethod 는 대상 서버가 이 본문을 폼으로 읽어 _method 를 찾을 수 있는지 본다. 폼이 아닌 것이 확실한 타입 말고는
// 타입이 없거나 모르는 것도 모두 폼으로 본다. 폼과 multipart 를 나누는 법은 서버마다 달라서, 나누지 않고 낱말이 어디에든 있는지만 본다.
func bodyMayNameMethod(h http.Header, data string) bool {
	contentType := strings.TrimSpace(h.Get("Content-Type"))
	mediaType, params, err := mime.ParseMediaType(contentType)
	if data == "" || err == nil && maskAPINotForm.MatchString(mediaType) {
		return false
	}
	// 읽지 못하는 타입, 압축한 본문, ASCII 와 다른 charset 이면 낱말이 보이지 않을 수 있다
	encoding := h.Get("Content-Encoding")
	return err != nil && contentType != "" || encoding != "" && !strings.EqualFold(encoding, "identity") ||
		!maskAPIFormCharset.MatchString(params["charset"]) || mayNameMethod(data)
}

// formMayNameMethod 는 호출자가 multipart 로 부른 폼을 본다. 게이트는 글 칸을 다시 쓰고, 파일 칸은 온 머리말 그대로 보낸다.
func formMayNameMethod(form *multipart.Form) bool {
	for name, values := range form.Value {
		if mayNameMethod(name) || mayNameMethod(strings.Join(values, "\n")) {
			return true
		}
	}
	for _, files := range form.File {
		for _, f := range files {
			for _, values := range f.Header {
				if mayNameMethod(strings.Join(values, "\n")) {
					return true
				}
			}
		}
	}
	return false
}

// mayNameMethod 는 쿼리나 본문 s 에 서버가 _method 로 읽을 수 있는 낱말이 있는지 본다. 글자 그대로와, 퍼센트 표기를 풀고 "\" 를 뗀 것을 모두 본다.
// Rack · Spring · Yii 는 폼에서, Express 는 쿼리에서, Symfony 는 둘 다에서 _method 로 메서드를 바꾼다.
func mayNameMethod(s string) bool {
	return maskAPIEncodedWord.MatchString(s) || hasMethodWord(s) || strings.ContainsAny(s, `%\`) && hasMethodWord(unescapeForm(s))
}

// hasMethodWord 는 s 에 _method 라는 낱말이 있는지 본다. PHP 는 이름의 점과 빈칸("+")을 "_" 로 읽고, ASP.NET 은 대소문자를 가리지 않는다.
// payment_method 나 _methods 처럼 앞뒤에 글자나 숫자가 붙은 것은 세지 않는다.
func hasMethodWord(s string) bool {
	const word = "method"
	for i := 1; i+len(word) <= len(s); i++ {
		end := i + len(word)
		if s[i]|0x20 == word[0] && strings.IndexByte("_. +", s[i-1]) >= 0 && strings.EqualFold(s[i:end], word) &&
			(i == 1 || !isAlnum(s[i-2])) && (end == len(s) || !isAlnum(s[end])) {
			return true
		}
	}
	return false
}

func isAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z'
}

// unescapeForm 은 s 의 퍼센트 표기를 풀고 "\" 를 뗀다. 틀린 표기는 그대로 둔다.
func unescapeForm(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		var c [1]byte
		if s[i] == '%' && i+2 < len(s) {
			if _, err := hex.Decode(c[:], []byte(s[i+1:i+3])); err == nil {
				out, i = append(out, c[0]), i+2
				continue
			}
		}
		if s[i] != '\\' {
			out = append(out, s[i])
		}
	}
	return string(out)
}

// maskAPI 는 응답을 준 요청 r(http.Response.Request)의 X-PII-API 값이다. 보내지 않아야 하면 빈 문자열이다.
// data 는 호출자가 넣은 본문이고, form 은 호출자가 multipart 로 불렀을 때 그 폼이다(아니면 nil). 폼의 _method 를 찾는 데만 쓴다.
func maskAPI(r *http.Request, data string, form *multipart.Form) string {
	if r == nil || r.URL == nil || r.URL.Opaque != "" || maskAPIOverridden(r, data, form) {
		return ""
	}
	u := r.URL
	if u.Scheme != "http" && u.Scheme != "https" || !maskAPIMethod.MatchString(r.Method) || !maskAPIHost.MatchString(u.Host) {
		return ""
	}
	// 대상에 보낸 경로와 같은 표기다. 공백, ?, #, ASCII 가 아닌 글자는 퍼센트로 적혀 있다.
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if path[0] != '/' {
		return ""
	}
	api := r.Method + " " + u.Scheme + "://" + u.Host + path
	if len(api) > maskAPIMaxBytes {
		return ""
	}
	return api
}
