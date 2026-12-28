package libproxy

// [wasl] 마스킹 서비스에 응답을 준 API 를 알리는 헤더(X-PII-API) 검증. 주소와 값은 모두 지어낸 것이다.

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestMaskAPI(t *testing.T) {
	const h = "https://api.shop.example"
	long := strings.Repeat("a", maskAPIMaxBytes-len("GET "+h+"/"))
	for _, c := range []struct{ name, method, url, want string }{
		{"plain", "GET", h + "/v1/users/123", "GET " + h + "/v1/users/123"},
		{"http", "PATCH", "http://api.shop.example/v1", "PATCH http://api.shop.example/v1"},
		{"query", "GET", h + "/v1/users?phone=0551234567", "GET " + h + "/v1/users"},
		{"empty query", "GET", h + "/v1/users?", "GET " + h + "/v1/users"},
		{"fragment", "GET", h + "/v1/users#0551234567", "GET " + h + "/v1/users"},
		{"user info", "GET", "https://sara:pass@api.shop.example/v1", "GET " + h + "/v1"},
		{"empty path", "GET", h, "GET " + h + "/"},
		{"empty path with a query", "GET", h + "?phone=0551234567", "GET " + h + "/"},
		{"port", "GET", h + ":8443/v1", "GET " + h + ":8443/v1"},
		{"IPv4", "GET", "http://192.0.2.7:8080/v1", "GET http://192.0.2.7:8080/v1"},
		{"upper case host", "GET", "HTTPS://API.Shop.example/v1", "GET https://API.Shop.example/v1"},
		{"space in the path", "GET", h + "/v1/a b", "GET " + h + "/v1/a%20b"},
		{"escapes stay as sent", "GET", h + "/v1/a%2Fb%3Fc%23d", "GET " + h + "/v1/a%2Fb%3Fc%23d"},
		{"text in the path", "GET", h + "/v1/사람", "GET " + h + "/v1/%EC%82%AC%EB%9E%8C"},
		{"longest", "GET", h + "/" + long, "GET " + h + "/" + long},

		{"too long", "GET", h + "/" + long + "a", ""},
		{"lower case method", "get", h + "/v1", ""},
		{"method with a sign", "M-SEARCH", h + "/v1", ""},
		{"short method", "GO", h + "/v1", ""},
		{"long method", "ABCDEFGHIJK", h + "/v1", ""},
		{"no method", "", h + "/v1", ""},
		{"IPv6", "GET", "http://[2001:db8::1]:8080/v1", ""},
		{"empty port", "GET", h + ":/v1", ""},
		{"dot after the host", "GET", h + "./v1", ""},
		{"underscore in the host", "GET", "https://api_shop.example/v1", ""},
		{"host that is not ASCII", "GET", "https://가게.example/v1", ""},
		{"Kelvin sign in the host", "GET", "https://boo\u212a.example/v1", ""},
		{"no host", "GET", "https:///v1", ""},
		{"opaque", "GET", "https:api.shop.example/v1", ""},
		{"other scheme", "GET", "ftp://api.shop.example/v1", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, err := url.Parse(c.url)
			if err != nil {
				t.Fatal(err)
			}
			if got := maskAPI(&http.Request{Method: c.method, URL: u}, "", nil); got != c.want {
				t.Errorf("maskAPI = %q, want %q", got, c.want)
			}
		})
	}
	if got := maskAPI(nil, "", nil); got != "" {
		t.Errorf("maskAPI(nil) = %q", got)
	}
}

// apiCall 은 대상 API 와 마스킹 서비스를 띄우고 프록시를 한 번 부른다. 마스킹 서비스가 받은 X-PII-API 의 모든 줄,
// 대상이 받은 요청들, 프록시 결과, 대상의 주소를 돌려준다. 대상은 /old 를 /new?phone=... 로, /keep 을 같은 메서드로 넘긴다.
func apiCall(t *testing.T, viaCLI bool, reply func(http.ResponseWriter, *http.Request, []byte), call func(base string) Request) (api []string, atTarget []*http.Request, r maskResult, base string) {
	t.Helper()
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		atTarget = append(atTarget, r)
		mu.Unlock()
		switch r.URL.Path {
		case "/old":
			http.Redirect(w, r, "/new/0551234567?phone=0559876543", http.StatusFound)
		case "/keep":
			http.Redirect(w, r, "/new/0551234567", http.StatusTemporaryRedirect)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-PII-API", "GET https://from-target.example/")
			_, _ = io.WriteString(w, maskJSONBody)
		}
	}))
	t.Cleanup(target.Close)
	m := newFakeMasker(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		mu.Lock()
		api = r.Header.Values("X-PII-API")
		mu.Unlock()
		reply(w, r, body)
	})
	withMaskDefault(t, m.URL, "listed")
	withGoodPAT(t)
	req, path := call(target.URL), "/"
	if viaCLI {
		req.AccessToken, path = testPATGood, "/cli"
	}
	r = maskCall(t, req, path)
	if m.count() != 1 {
		t.Fatalf("masking calls = %d, want 1: %s", m.count(), r.raw)
	}
	mu.Lock()
	defer mu.Unlock()
	return api, atTarget, r, target.URL
}

func TestMaskAPIHeader(t *testing.T) {
	for _, viaCLI := range []bool{false, true} {
		for _, c := range []struct {
			name, method, path string
			headers, params    map[string]string
			data               string
			want               string // 대상 주소 앞에 메서드가, 뒤에 경로가 붙는다. 비어 있으면 헤더가 없다
		}{
			{name: "query and params", method: "GET", path: "/v1/users/7?phone=0559876543", params: map[string]string{"q": "0559876543"}, want: "GET /v1/users/7"},
			{name: "redirect", method: "POST", path: "/old", want: "GET /new/0551234567"},
			{name: "redirect that keeps the method", method: "POST", path: "/keep", want: "POST /new/0551234567"},
			{name: "caller sends the header", method: "GET", path: "/v1/users/7", headers: map[string]string{"x-pii-api": "GET https://forged.example/"}, want: "GET /v1/users/7"},
			{name: "caller sends Host", method: "GET", path: "/v1/users/7", headers: map[string]string{"Host": "forged.example"}, want: "GET /v1/users/7"},
			{name: "caller sends an override", method: "POST", path: "/v1/users/7", headers: map[string]string{"x-http-method-override": "GET"}},
			{name: "override goes along the redirect", method: "GET", path: "/old", headers: map[string]string{"X-Original-URL": "/v1/users/7"}},
			{name: "_method in params", method: "POST", path: "/v1/users/7", params: map[string]string{"_method": "PUT"}},
			{name: "_method in a form", method: "POST", path: "/v1/users/7", headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, data: "_method=PUT"},
			{name: "_method in a form without a type", method: "POST", path: "/v1/users/7", data: "_method=PUT"},
			{name: "form", method: "POST", path: "/v1/users/7", headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, data: "a=1", want: "POST /v1/users/7"},
			{name: "headers of a usual call", method: "GET", path: "/v1/users/7", headers: map[string]string{"Accept": "*/*", "Origin": "https://app.example", "X-Requested-With": "XMLHttpRequest", "X-Forwarded-For": "192.0.2.1", "X-Forwarded-Proto": "https"}, want: "GET /v1/users/7"},
			{name: "method the service refuses", method: "get", path: "/v1/users/7", headers: map[string]string{"X-PII-API": "GET https://forged.example/"}},
			{name: "too long", method: "GET", path: "/" + strings.Repeat("a", maskAPIMaxBytes)},
		} {
			name := "web/" + c.name
			if viaCLI {
				name = "cli/" + c.name
			}
			t.Run(name, func(t *testing.T) {
				api, atTarget, r, base := apiCall(t, viaCLI, maskLikeService, func(base string) Request {
					return Request{Url: base + c.path, Method: c.method, Headers: c.headers, Params: c.params, Data: c.data}
				})
				if resp := r.response(t); resp.Headers["x-pii-api"] != "" || strings.Contains(resp.Data, maskMarker) {
					t.Errorf("response: %s", r.raw)
				}
				if c.want == "" {
					if len(api) != 0 {
						t.Errorf("X-PII-API = %q, want none", api)
					}
				} else if want := strings.Replace(c.want, " ", " "+base, 1); len(api) != 1 || api[0] != want {
					t.Errorf("X-PII-API = %q, want %q", api, want)
				}
				// 대상으로 가는 헤더는 전과 같다: 호출자가 넣은 것만 간다
				sent := ""
				for k, v := range c.headers {
					if strings.EqualFold(k, "X-PII-API") {
						sent = v
					}
				}
				if got := strings.Join(atTarget[0].Header.Values("X-PII-API"), ","); got != sent {
					t.Errorf("X-PII-API at the target = %q, want %q", got, sent)
				}
				if want := strings.TrimPrefix(base, "http://"); atTarget[0].Host != want {
					t.Errorf("Host at the target = %q, want %q", atTarget[0].Host, want)
				}
			})
		}
	}
}

// 헤더의 내용은 마스킹 서비스로만 간다. 리다이렉트된 경로는 지금도 어디에도 남지 않으므로, 이 경로로 새는지 본다.
func TestMaskAPIStaysOutOfRecords(t *testing.T) {
	for name, reply := range map[string]func(http.ResponseWriter, *http.Request, []byte){
		"masked": maskLikeService,
		"refused": func(w http.ResponseWriter, r *http.Request, _ []byte) {
			w.Header().Set("X-PII-API", r.Header.Get("X-PII-API"))
			maskReplyError(w, http.StatusBadRequest, "invalid_api")
		},
		"broken connection": func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			api, _, r, _ := apiCall(t, false, reply, func(base string) Request { return Request{Url: base + "/old", Method: "GET"} })
			if len(api) != 1 || !strings.HasSuffix(api[0], "/new/0551234567") {
				t.Fatalf("X-PII-API = %q", api)
			}
			for where, s := range map[string]string{"response": r.raw, "audit line": r.audit, "siem line": r.siem, "logs": r.logs} {
				if strings.Contains(s, "0551234567") {
					t.Errorf("%s has the path of the API: %s", where, s)
				}
			}
		})
	}
}

func TestMaskAPIOverridden(t *testing.T) {
	const formType, base = "application/x-www-form-urlencoded", "https://api.shop.example/v1/users/7"
	type call struct {
		name, method, url, contentType, data string
		header                               string
		host                                 string
		form                                 *multipart.Form
		want                                 bool
	}
	file := func(disposition string) map[string][]*multipart.FileHeader {
		return map[string][]*multipart.FileHeader{"a": {{Header: textproto.MIMEHeader{"Content-Disposition": {disposition}}}}}
	}
	calls := []call{
		{name: "_method in the query", url: base + "?_method=PUT", want: true},
		{name: "_method in the query, escaped", url: base + "?%5Fmethod=PUT", want: true},
		{name: "query value that does not parse", url: base + "?a=%zz"},
		{name: "payment_method and method in the query", url: base + "?payment_method=card&method=card"},
		{name: "_method in a form", contentType: formType + "; charset=utf-8", data: "a=1&_method=PUT", want: true},
		{name: "_method after a wrong escape", contentType: formType, data: "a=%zz&%5fmethod=PUT", want: true},
		{name: "_method as a value", contentType: formType, data: "a=_method", want: true},
		{name: "form without _method", contentType: formType, data: "payment_method=card&method=card&a=this+method&discount=100%&=1&&b"},
		{name: "form of Windows", contentType: formType + "; charset=windows-1252", data: "a=1"},
		{name: "form that did not go along a redirect", method: "GET", contentType: formType, data: "_method=PUT"},
		{name: "form in another charset", contentType: formType + "; charset=utf-16", data: "a=1", want: true},
		{name: "_method in a form without a type", data: "_method=PUT", want: true},
		{name: "_method in a form of a blank type", contentType: " ", data: "_method=PUT", want: true},
		{name: "form without a type and _method", data: "payment_method=card"},
		{name: "_method in a form of an unknown type", contentType: "application/x-url-encoded", data: "_method=PUT", want: true},
		{name: "type that does not parse", contentType: "application/json, " + formType, data: "a=1", want: true},
		{name: "form type that does not parse", contentType: "multipart/form-data; =", data: "a=1", want: true},
		{name: "_method in a multipart call", form: &multipart.Form{Value: map[string][]string{"_method": {"PUT"}}}, want: true},
		{name: "_method in a value of a multipart call", form: &multipart.Form{Value: map[string][]string{"a": {"1", "_method"}}}, want: true},
		{name: "multipart call", form: &multipart.Form{Value: map[string][]string{"payment_method": {"card"}}, File: file(`form-data; name="a"; filename="John's file.txt"`)}},
		{name: "_method in a file of a multipart call", form: &multipart.Form{File: file(`form-data; name="_method"; filename*=utf-8''x`)}, want: true},
		{name: "_method as a file of a multipart call", form: &multipart.Form{File: file(`form-data; name="_method"; filename="x"`)}, want: true},
		{name: "two names in a file of a multipart call", form: &multipart.Form{File: file(`form-data; name="a"; filename="x"; name="_method"`)}, want: true},
		{name: "JSON", contentType: "application/json; charset=utf-8", data: `{"_method":"PUT","a":"%zz"}`},
		{name: "JSON of an API", contentType: "application/vnd.api+json", data: `%zz`},
		{name: "unknown type", contentType: "application/javascript", data: "a%b"},
		{name: "multipart type that ends in +json", contentType: "multipart/x+json; boundary=b", data: "_method", want: true},
		{name: "no body"},
		{name: "no body, form type", contentType: formType},
		{name: "another Host", host: "other.example", want: true},
		{name: "the same Host", host: "API.shop.example"},
		{name: "underscores", header: "X_Http_Method_Override", want: true},
		{name: "X-Forwarded-For", header: "X-Forwarded-For"},
		{name: "Via", header: "Via"},
	}
	// 서버가 _method 로 고쳐 읽을 수 있는 이름
	for name, want := range map[string]bool{"%5Fmethod": true, ".method": true, "+_method": true, " _method": true, "+method": true, "_method%00x": true, "_method[]": true,
		"_METHOD": true, "a=1;_method": true, "a=1; _method": true, "_method]": true, "[_method]": true, "%5B_method%5D": true, "x[_method]": true,
		"_methods": false, "_method2": false, "a_method": false, "a.method": false, "a+method": false, "payment%5Fmethod": false, "a_%6Dethod": false} {
		calls = append(calls, call{name: "form name " + name, contentType: formType, data: name + "=PUT", want: want}, call{name: "query name " + name, url: base + "?" + name + "=PUT", want: want})
	}
	for _, c := range []struct {
		name, disposition string
		want              bool
	}{
		{"plain", `form-data; name="_method"`, true},
		{"no quotes", `form-data; name=_method`, true},
		{"single quotes", `form-data; name='_method'`, true},
		{"attachment", `attachment; name="_method"`, true},
		{"two names", `form-data; name="a"; name="_method"`, true},
		{"no name", `form-data`, false},
		{"empty name", `form-data; name=""`, false},
		{"does not parse", `form-data; name="_method`, true},
		{"name*", `form-data; name="a"; name*=utf-8''_method`, true},
		{"backslash", `form-data; name="_\method"`, true},
		{"encoded word", `form-data; name="=?utf-8?Q?=5Fmethod?="`, true},
		{"encoded word in base64", `form-data; name="=?utf-8?B?X21ldGhvZA==?="`, true},
		{"dot", `form-data; name=".method"`, true},
		{"brackets", `form-data; name="[_method]"`, true},
		{"name in another value", `form-data; name="a"; x="; name=_method"`, true},
		{"another header", "form-data; name=\"a\"\r\nX-Content-Disposition: form-data; name=\"_method\"", true},
		{"file", `form-data; name="_method"; filename="x"`, true},
		{"two lines", "form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"_method\"", true},
		{"other name", `form-data; name="payment_method"`, false},
		{"other file", `form-data; name="a"; filename="John's file.txt"`, false},
		{"file name with signs", `form-data; name="a"; filename="a*\"b.txt"`, false},
	} {
		for _, kind := range []string{"form-data", "mixed", "related", "x-other"} {
			calls = append(calls, call{name: "multipart/" + kind + " " + c.name, contentType: "multipart/" + kind + "; boundary=b", want: c.want,
				data: "--b\r\nContent-Disposition: " + c.disposition + "\r\n\r\nPUT\r\n--b--\r\n"})
		}
	}
	const part, method = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1", "--b\nContent-Disposition: form-data; name=\"_method\"\n\nPUT"
	for _, c := range []struct {
		name, contentType, data string
		want                    bool
	}{
		{"two parts", "multipart/form-data; boundary=b", part + "\r\n" + part + "\r\n--b--\r\n", false},
		{"quoted boundary", `multipart/form-data; boundary="b"`, part + "\r\n--b--", false},
		{"part after a line feed", "multipart/form-data; boundary=b", part + "\n" + method + "\r\n--b--\r\n", true},
		{"part after the end", "multipart/form-data; boundary=b", part + "\r\n--b--\r\n" + method + "\r\n--b--\r\n", true},
		{"two boundaries", "multipart/form-data; boundary=B; xboundary=b", part + "\r\n" + method + "\r\n--b--\r\n", true},
		{"boundary with a comma", `multipart/form-data; boundary="b,x"`, part + "\r\n" + method + "\r\n--b--\r\n", true},
		{"binary file", "multipart/form-data; boundary=b", part + "\x00\\%\xff=?\r\n--b--\r\n", false},
	} {
		calls = append(calls, call{name: "multipart body, " + c.name, contentType: c.contentType, data: c.data, want: c.want})
	}
	// 목록에서 이름을 지우면 실패하도록 여기에 다시 적는다
	headers := strings.Fields(`X-HTTP-Method-Override X-HTTP-Method X-Method-Override X-Forwarded-Method X-Original-Method X-Method X-Envoy-Original-Method
		X-Original-URL X-Original-URI X-Rewrite-URL X-Forwarded-Uri X-Forwarded-Path X-Forwarded-Prefix X-Original-Path X-Envoy-Original-Path
		Forwarded X-Forwarded-Host X-Original-Host X-Forwarded-Server X-Host X-HTTP-Host-Override`)
	if len(headers) != len(maskAPIOverrideHeaders) {
		t.Errorf("%d headers here, %d in the list", len(headers), len(maskAPIOverrideHeaders))
	}
	for _, h := range headers {
		calls = append(calls, call{name: h, header: http.CanonicalHeaderKey(h), want: true}, call{name: h + " on GET", method: "GET", header: http.CanonicalHeaderKey(h), want: true})
	}
	// 폼이 아닌 것이 확실한 타입은 낱말이 있어도 이름을 보낸다
	for _, contentType := range strings.Fields(`application/json text/json application/problem+json application/xml text/xml application/soap+xml image/svg+xml
		application/x-ndjson application/graphql text/plain text/csv application/octet-stream image/png audio/mpeg video/mp4 application/pdf application/zip
		application/protobuf application/x-protobuf application/vnd.google.protobuf application/grpc application/grpc-web+proto application/yaml application/x-yaml text/yaml`) {
		calls = append(calls, call{name: contentType, contentType: contentType, data: "%zz&_method=PUT"})
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			if c.url == "" {
				c.url = base
			}
			if c.method == "" {
				c.method = "POST"
			}
			u, err := url.Parse(c.url)
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Method: c.method, URL: u, Host: c.host, Header: http.Header{}}
			if c.contentType != "" {
				r.Header.Set("Content-Type", c.contentType)
			}
			if c.header != "" {
				r.Header[c.header] = []string{""}
			}
			if got := maskAPI(r, c.data, c.form); (got == "") != c.want {
				t.Errorf("maskAPI = %q, want it left out: %v", got, c.want)
			}
		})
	}
}

// 압축했다고 적은 폼은 읽을 수 없으므로 이름을 보내지 않는다.
func TestMaskAPIEncodedForm(t *testing.T) {
	u := &url.URL{Scheme: "https", Host: "api.shop.example", Path: "/v1"}
	for encoding, sent := range map[string]bool{"gzip": false, "identity": true} {
		r := &http.Request{Method: "POST", URL: u, Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Content-Encoding": {encoding}}}
		if got := maskAPI(r, "a=1", nil); (got != "") != sent {
			t.Errorf("%s: maskAPI = %q, want it sent: %v", encoding, got, sent)
		}
	}
}

// 호출자가 multipart 로 부르면 폼은 게이트가 다시 만들어 보낸다. 게이트의 요청 JSON 이 든 칸은 폼으로 세지 않는다.
func TestMaskAPIMultipartCall(t *testing.T) {
	for disposition, sent := range map[string]bool{
		`form-data; name="_method"`:                             false,
		`form-data; name="payment_method"`:                      true,
		`form-data; name="a"; filename="x.txt"`:                 true,
		`form-data; name="_method"; filename="x.txt"`:           false,
		`form-data; name="_method"; filename*=utf-8''x`:         false,
		`form-data; name="a"; filename="x"; filename*=utf-8''x`: true,
		`form-data; FileName=a;name="[_method]"`:                false,
		`form-data; FileName=a; name="; name=_method"`:          false,
	} {
		t.Run(disposition, func(t *testing.T) {
			target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
			var api []string
			m := newFakeMasker(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
				api = r.Header.Values("X-PII-API")
				maskLikeService(w, r, body)
			})
			withMaskDefault(t, m.URL, "listed")
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			_ = form.WriteField("proxyRequestData", `{"method":"POST","url":"`+target.URL+`/v1/users/7"}`)
			w, _ := form.CreatePart(textproto.MIMEHeader{"Content-Disposition": {disposition}})
			_, _ = io.WriteString(w, "PUT")
			_ = form.Close()
			r := httptest.NewRequest("POST", "/", &body)
			r.Header.Set("Origin", "validorigin1.com")
			r.Header.Set("Content-Type", form.FormDataContentType())
			rec := httptest.NewRecorder()
			proxyHandler(rec, r)
			if m.count() != 1 || (len(api) == 1) != sent {
				t.Errorf("masking calls = %d, X-PII-API = %q, want it sent: %v: %s", m.count(), api, sent, rec.Body)
			}
		})
	}
}
