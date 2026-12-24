package libproxy

// [wasl] 응답 헤더의 로그인 쿠키와 토큰 가리기 검증. 시험 데이터는 모두 지어낸 값이다.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	fakeSecret = "fictional-Zq8Lm2Xw"
	fakeJWT    = "eyJmaWN0aW9uYWwiOjF9.eyJzdWIiOiJub2JvZHkifQ.c2lnbmF0dXJl"
)

func TestMaskHeaderValue(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		// 쿠키: 이름과 속성은 두고 값만
		{"set-cookie", "SID=" + fakeSecret + "; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT; HttpOnly; Secure; SameSite=Lax",
			"SID=***; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT; HttpOnly; Secure; SameSite=Lax"},
		{"Set-Cookie", "a=" + fakeSecret, "a=***"},
		{"set-cookie", "a=b=" + fakeSecret + "==; Max-Age=60;Domain=example.com", "a=***; Max-Age=60;Domain=example.com"},
		{"set-cookie", "SID=; Path=/; Max-Age=0", "SID=; Path=/; Max-Age=0"},
		{"set-cookie", `SID=""; Max-Age=0`, `SID=""; Max-Age=0`},
		{"set-cookie", fakeSecret + "; Path=/", "***; Path=/"},
		{"set-cookie", `a="x;` + fakeSecret + `"; Path=/`, "a=***; ***; Path=/"},
		{"set-cookie", "a=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT, b=" + fakeSecret + "; Path=/", "a=***; Expires=Wed, 21 Oct 2099 07:28:00 GMT, b=***; Path=/"},
		{"cookie", "a=" + fakeSecret + "; theme=" + fakeSecret + "; c=", "a=***; theme=***; c="},
		// 토큰 헤더
		{"authorization", "Bearer " + fakeSecret, "Bearer ***"},
		{"authorization", fakeSecret, "***"},
		{"x-auth-token", fakeSecret, "***"},
		{"x-access-token", fakeSecret, "***"},
		{"x-refresh-token", fakeSecret, "***"},
		{"x-csrf-token", fakeSecret, "***"},
		{"x-xsrf-token", fakeSecret, "***"},
		{"accesstoken", fakeSecret, "***"},
		{"x-api-key", fakeSecret, "***"},
		{"x-session-id", fakeSecret, "***"},
		{"x-auth-token", "", ""},
		// 주소
		{"location", "https://app.example.com/cb?code=" + fakeSecret + "&state=xyz", "https://app.example.com/cb?code=***&state=xyz"},
		{"location", "/cb?lang=ar&access_token=" + fakeSecret + "#id_token=" + fakeSecret, "/cb?lang=ar&access_token=***#id_token=***"},
		{"location", "/a?sessionId=" + fakeSecret + "&page=2", "/a?sessionId=***&page=2"},
		{"location", "/a;jsessionid=" + fakeSecret + "?page=2", "/a;jsessionid=***?page=2"},
		{"location", "https://user:" + fakeSecret + "@example.com/", "https://***@example.com/"},
		{"location", "/login?next=" + url.QueryEscape("https://app.example.com/cb?code="+fakeSecret+"&x=1"),
			"/login?next=" + url.QueryEscape("https://app.example.com/cb?code=***&x=1")},
		{"location", "/login?next=/cb?code=" + fakeSecret + "&x=1", "/login?next=/cb?code=***&x=1"},
		{"location", "/dl?X-Amz-Signature=" + fakeSecret + "&X-Amz-Expires=60", "/dl?X-Amz-Signature=***&X-Amz-Expires=60"},
		{"refresh", "0; url=https://example.com/?token=" + fakeSecret, "0; url=https://example.com/?token=***"},
		{"link", `<https://example.com/v1?token=` + fakeSecret + `&p=2>; rel="next"`, `<https://example.com/v1?token=***&p=2>; rel="next"`},
		{"x-user", fakeJWT, "***"},
	} {
		if got := maskHeaderValue(c.name, c.in); got != c.want {
			t.Errorf("%s: %q\n got %q\nwant %q", c.name, c.in, got, c.want)
		}
	}
}

// 로그인 값이 아닌 헤더는 바이트까지 그대로다.
func TestMaskHeaderValueLeavesOthers(t *testing.T) {
	for name, value := range map[string]string{
		"content-type":                     "multipart/form-data; boundary=token123",
		"cache-control":                    "private, max-age=600",
		"etag":                             `W/"33a64df551425fcc55e4d42a148795d9f25f89d4"`,
		"x-request-id":                     "0f8fad5b-d9cb-469f-a165-70867728950e",
		"traceparent":                      "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		"x-b3-traceid":                     "463ac35c9f6413ad48485a3953bb6124",
		"date":                             "Wed, 21 Oct 2099 07:28:00 GMT",
		"content-length":                   "1024",
		"content-security-policy":          "default-src 'self'; report-uri /csp?v=1&app=web",
		"www-authenticate":                 `Bearer realm="example", error="invalid_token"`,
		"access-control-allow-headers":     "Authorization, X-Auth-Token",
		"access-control-allow-credentials": "true",
		"x-ratelimit-remaining-tokens":     "149984",
		"x-token-type":                     "Bearer",
		"x-token-expires-in":               "3600",
		"x-csrf-header":                    "X-CSRF-TOKEN",
		"x-csrf-param":                     "_csrf",
		"x-session-timeout":                "1800",
		"x-next-page-token":                "p2",
		"x-continuation-token":             "p2",
		"location":                         "/items?countryCode=SA&page=2&keyword=a%20b&next=%2Fhome%3Ftab%3D1",
		"link":                             `<https://example.com/v1?page_token=abc&pageToken=abc&limit=10>; rel="next"`,
	} {
		if got := maskHeaderValue(name, value); got != value {
			t.Errorf("%s: %q became %q", name, value, got)
		}
	}
}

func secretHeaderTarget(t *testing.T) *fakeMaskTarget {
	return newFakeMaskTarget(t, http.StatusCreated, http.Header{
		"Content-Type":  {"application/json"},
		"X-Request-Id":  {"req-1"},
		"Set-Cookie":    {"theme=" + fakeSecret, "SID=" + fakeSecret + "; Path=/; HttpOnly"},
		"X-Auth-Token":  {fakeSecret},
		"Authorization": {"Bearer " + fakeSecret},
		"Location":      {"/cb?code=" + fakeSecret + "&lang=ar"},
	}, maskJSONBody)
}

// 마스킹 서비스가 꺼져 있을 때도, 켜져 있을 때도, 웹 경로와 /cli 모두에서 헤더를 가린다. 답하지 않으면 헤더도 본문도 나가지 않는다.
func TestSecretHeadersMaskedOnEveryCall(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	target := secretHeaderTarget(t)
	want := map[string]string{"content-type": "application/json", "x-request-id": "req-1", "set-cookie": "SID=***; Path=/; HttpOnly",
		"x-auth-token": "***", "authorization": "Bearer ***", "location": "/cb?code=***&lang=ar"}
	for _, c := range []struct{ name, base, profile string }{{"off", "", ""}, {"on", m.URL, "log"}, {"down", down.URL, "log"}} {
		t.Run(c.name, func(t *testing.T) {
			withMaskDefault(t, c.base, c.profile)
			withGoodPAT(t)
			for _, path := range []string{"/", "/cli"} {
				for _, binary := range []bool{false, true} {
					name := fmt.Sprintf("%s wantsBinary=%v", path, binary)
					r := maskCallRaw(t, maskDefaultBody(target.URL+"/x", "", true, binary), path)
					if strings.Contains(r.raw, fakeSecret) {
						t.Errorf("%s: secret returned: %s", name, r.raw)
					}
					if c.name == "down" {
						r.errorMessage(t)
						continue
					}
					headers := r.response(t).Headers
					for k, v := range want {
						if headers[k] != v {
							t.Errorf("%s: %s = %q, want %q", name, k, headers[k], v)
						}
					}
				}
			}
		})
	}
}

// 리다이렉트된 주소에 닿지 못하면 Go 오류가 그 주소를 인용한다. 거기 든 코드도 가린다.
func TestRedirectErrorHidesSecret(t *testing.T) {
	withMask(t, "")
	for _, c := range []struct{ location, want string }{
		{"http://127.0.0.1:1/cb?code=" + fakeSecret + "&lang=ar", `Get "http://127.0.0.1:1/cb?code=***&lang=ar"`},
		{"http://[::1/cb?code=" + fakeSecret, "failed to parse Location header"},
	} {
		target := newFakeMaskTarget(t, http.StatusFound, http.Header{"Location": {c.location}}, "")
		r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET"}, "/")
		if strings.Contains(r.logs+r.audit+r.siem, fakeSecret) {
			t.Errorf("secret logged: %s", r.logs)
		}
		message := r.errorMessage(t)
		if strings.Contains(message, fakeSecret) || !strings.Contains(message, c.want) {
			t.Errorf("message = %q, want %q", message, c.want)
		}
	}
	err := &url.Error{Op: "Get", URL: "http://example.com/", Err: errors.New(`malformed MIME header line: Set-Cookie ` + fakeSecret)}
	if got := upstreamErrorText(err); strings.Contains(got, fakeSecret) {
		t.Errorf("error text = %q", got)
	}
}
