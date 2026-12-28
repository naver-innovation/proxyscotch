package libproxy

// [wasl] 응답 헤더의 로그인 쿠키와 토큰 가리기 검증. 시험 데이터는 모두 지어낸 값이다.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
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

// HTTP/2 대상도 같은 상한에 걸리고, 이유가 보인다.
func TestResponseHeaderLimitHTTP2(t *testing.T) {
	withMask(t, "")
	count, size := 0, 0
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("proto = %s", r.Proto)
		}
		for i := 0; i < count; i++ {
			w.Header().Add("X-A", strings.Repeat("x", size))
		}
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	old := targetTransport
	defer func() { targetTransport = old }()
	targetTransport = old.Clone()
	targetTransport.TLSClientConfig = &tls.Config{RootCAs: target.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	for _, c := range []struct {
		count, size int
		want        string
	}{
		{400, 3 << 10, "response header list larger than advertised limit"}, // 되풀이되는 헤더라 압축된 크기는 작다
		{40, 64 << 10, "(for example, response headers over 1048576 bytes)"},
	} {
		count, size = c.count, c.size
		if m := maskCall(t, Request{Url: target.URL + "/x", Method: "GET"}, "/").errorMessage(t); !strings.Contains(m, c.want) {
			t.Errorf("%d headers of %d bytes: message = %q", c.count, c.size, m)
		}
	}
}

func checkMask(t *testing.T, cases [][3]string) {
	t.Helper()
	for _, c := range cases {
		if got := maskHeaderValue(c[0], c[1]); got != c[2] {
			t.Errorf("%s: %q\n got %q\nwant %q", c[0], c[1], got, c[2])
		}
	}
}

func TestMaskSetCookie(t *testing.T) {
	const s = fakeSecret
	const day = "Expires=Wed, 21 Oct 2099 07:28:00 GMT"
	for _, c := range [][2]string{
		{"SID=" + s + "; Path=/; " + day + "; HttpOnly; Secure; SameSite=Lax", "SID=***; Path=/; " + day + "; HttpOnly; Secure; SameSite=Lax"},
		{"a=" + s, "a=***"},
		{"a=b=" + s + "==; Max-Age=60;Domain=example.com", "a=***; Max-Age=60;Domain=example.com"},
		{"a=" + s + "; PATH=/app; hTTPoNLY; Partitioned; Priority=High; Version=1; Discard; SameParty; Domain=.example.com", "a=***; PATH=/app; hTTPoNLY; Partitioned; Priority=High; Version=1; Discard; SameParty; Domain=.example.com"},
		{"a=" + s + "; Domain=localhost; Max-Age=-1; Expires=0", "a=***; Domain=localhost; Max-Age=-1; Expires=0"},
		{"a=" + s + "; Expires=Wed, 21-Oct-2099 07:28:00 GMT", "a=***; Expires=Wed, 21-Oct-2099 07:28:00 GMT"},
		{"a=" + s + "; Expires=Thu Jan 01 1970 00:00:00 GMT+0000", "a=***; Expires=Thu Jan 01 1970 00:00:00 GMT+0000"},
		{"a=" + s + "; Expires=Thu Jan  1 00:00:00 1970", "a=***; Expires=Thu Jan  1 00:00:00 1970"},
		// 지우는 쿠키
		{"SID=; Path=/; Max-Age=0", "SID=; Path=/; Max-Age=0"},
		{`SID=""; Max-Age=0`, `SID=""; Max-Age=0`},
		// 이름 없는 쿠키, 따옴표 안의 세미콜론
		{s + "; Path=/", "***; Path=/"},
		{"=" + s + "; Path=/", "=***; Path=/"},
		{`a="x;` + s + `"; Path=/`, "a=***;***; Path=/"},
		{`a="x; Path=` + s + `"; Path=/`, "a=***; Path=***; Path=/"},
		// 알려진 속성이라도 꼴이 다르면 가린다
		{"a=1; Path=/cb?token=" + s, "a=***; Path=***"},
		{"a=1; Domain=" + s + "; Max-Age=" + s + "; SameSite=" + s + "; Priority=" + s + "; Version=" + s, "a=***; Domain=***; Max-Age=***; SameSite=***; Priority=***; Version=***"},
		{"a=1; HttpOnly=" + s + "; Secure=" + s + "; Partitioned=" + s + "; Expires=" + s, "a=***; HttpOnly=***; Secure=***; Partitioned=***; Expires=***"},
		{"a=1; " + day + " " + s, "a=***; Expires=***"},
		{"a=1; x=" + s, "a=***; ***"},
		// 쉼표로 이어 붙인 쿠키
		{"a=1; " + day + ", b=" + s + "; Path=/", "a=***; " + day + ", b=***; Path=/"},
		{"a=1; Path=/, s[id]=" + s + "; Path=/", "a=***; Path=/, s[id]=***; Path=/"},
		{"a=1; Path=/, s/x=" + s, "a=***; Path=/, s/x=***"},
		{"a=1; Path=/,b =" + s, "a=***; Path=/,b =***"},
		{"a=1; Path=/, " + s + "; Path=/", "a=***; Path=/, ***; Path=/"},
		{"a=1; Secure, b=" + s + "; HttpOnly", "a=***; Secure, b=***; HttpOnly"},
		{"a=; Max-Age=0, b=" + s, "a=; Max-Age=0, b=***"},
		{"a=1, b=" + s, "a=***"},
	} {
		for _, name := range []string{"set-cookie", "Set-Cookie2", "x-set-cookie", "set cookie"} {
			checkMask(t, [][3]string{{name, c[0], c[1]}})
		}
	}
	for _, name := range []string{"cookie", "x-cookie"} {
		checkMask(t, [][3]string{{name, "a=" + s + "; theme=" + s + "; c=; " + s, "a=***; theme=***; c=; ***"}})
	}
}

// 이름 규칙의 낱말마다 하나씩 본다. 목록에서 하나를 빼면 깨진다.
func TestMaskSecretNames(t *testing.T) {
	both := strings.Fields("access_token refresh-token csrfToken xsrf accesstoken tokens token2 auth_tokens reset_token auth ticket auth_ticket sid connect.sid " +
		"client_secret credential session session_id phpsessid jwt bearer authorization x_csrf client_assertion code_verifier oauth_verifier SAMLResponse " +
		"password passwd pwd otp passcode api_key apikey access_key auth_key subscription-key function_key functions_key private_key master_key shared_key signing_key encryption_key " +
		"auth_code authorization_code oobCode verification_code verify_code reset_code login_code otp_code device_code user_code activation_code confirmation_code recovery_code mfa_code sms_code " +
		"passphrase password_reset password_name session_name session_reset pass pin totp otpcode invite_code email_code signin_code exchange_code next_api_token page_bot_token access_control_token " +
		"page_access_token next_auth_token page_refresh_token next_id_token page_login_token page_user_token sync_accesstoken")
	for _, name := range both {
		checkMask(t, [][3]string{
			{"X-" + name, fakeSecret, "***"},
			{"location", "/cb?a=1&" + name + "=" + fakeSecret + "&b=2", "/cb?a=1&" + name + "=***&b=2"},
		})
	}
	for _, name := range strings.Fields("code sig signature key cookie X-Amz-Signature data[token] %74oken") {
		checkMask(t, [][3]string{{"location", "/cb?" + name + "=" + fakeSecret + "&b=2", "/cb?" + name + "=***&b=2"}})
	}
	for _, name := range strings.Fields("authorization proxy-authorization x-auth-token ocp-apim-subscription-key x-vault-token accesstoken access-control-token") {
		checkMask(t, [][3]string{{name, fakeSecret, "***"}})
	}
	for _, scheme := range strings.Fields("Bearer Basic digest Token Negotiate DPoP") {
		checkMask(t, [][3]string{{"authorization", scheme + " " + fakeSecret, scheme + " ***"}})
	}
}

// 비밀 값이 아닌 이름은 그대로다. 값은 걸리면 가려질 만큼 길게 둔다.
func TestMaskKeepsOrdinaryNames(t *testing.T) {
	names := strings.Fields("lang state page countryCode error_code cache_key keyword author tokenizer max_tokens page_token pageToken nextPageToken author_code footprint hotplug api_keyword")
	for _, w := range strings.Fields("type expires expire expiry expiration expired in at ttl timeout duration lifetime count limit remaining reset used usage length " +
		"cost balance status valid active enabled disabled required supported policy consent algorithm alg method header param parameter name issued version age domain path") {
		if w == "reset" || w == "name" {
			names = append(names, "token_"+w, "api_key_"+w)
			continue
		}
		names = append(names, "session_"+w)
	}
	for _, w := range strings.Fields("page next prev previous continuation cursor sync nextpage") {
		names = append(names, w+"_token")
	}
	for _, w := range strings.Fields("max min total limit remaining used usage count prompt completion input output reset ratelimit") {
		names = append(names, w+"_tokens")
	}
	for _, name := range names {
		for _, c := range [][2]string{{"x-" + name, "ordinary-1234"}, {"location", "/cb?a=1&" + name + "=ordinary-1234&b=2"}} {
			checkMask(t, [][3]string{{c[0], c[1], c[1]}})
		}
	}
}

// 로그인 값이 아닌 헤더는 바이트까지 그대로다.
func TestMaskKeepsOrdinaryHeaders(t *testing.T) {
	for _, c := range [][2]string{
		{"content-type", "multipart/form-data; boundary=token123"},
		{"cache-control", "private, max-age=600"},
		{"etag", `W/"33a64df551425fcc55e4d42a148795d9f25f89d4"`},
		{"etag", `"abc?code=12345&x=2"`},
		{"x-request-id", "0f8fad5b-d9cb-469f-a165-70867728950e"},
		{"traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"},
		{"date", "Wed, 21 Oct 2099 07:28:00 GMT"},
		{"content-security-policy", "default-src 'self'; report-uri /csp?v=1&app=web"},
		{"strict-transport-security", "max-age=31536000; includeSubDomains"},
		{"server-timing", "auth;dur=12.5, db;dur=53"},
		{"www-authenticate", `Bearer realm="example", error="invalid_token", error_description="bearer token expired"`},
		{"www-authenticate", "Bearer error=invalid_token"},
		{"access-control-allow-headers", "Authorization, X-Auth-Token"},
		{"access-control-allow-credentials", "yes-please"},
		{"access-control-expose-headers", "X-Auth-Token"},
		{"x-code", "SUCCESS"},
		{"x-no-cookie", "true"},
		{"x-user-total-tokens", "14998"},
		{"x-debug", "tokens=1500"},
		{"x-total", "a=1&b=2/3"},
		{"x-content-signature", "sha256-abcdef"},
		{"x-message", "invalid token: expired"},
		{"content-disposition", `attachment; filename="report;code=final.txt"`},
		{"location", "/items?countryCode=SA&page=2&keyword=a%20b&next=%2Fhome%3Ftab%3D1&bad=%ZZ"},
		{"location", "https://h:8443/@scope/pkg//a@b/?email=a@example.com"},
		{"location", "https://[::1]:8443/x@y"},
		{"location", "https://[::1]/x@y"},
		{"link", `<https://example.com/v1?page_token=abc-1234&limit=10>; rel="next"`},
	} {
		checkMask(t, [][3]string{{c[0], c[1], c[1]}})
	}
}

// 짧은 숫자와 true · false 는 상태 코드나 표시다. OTP 와 비밀번호 류는 숫자도 가린다.
func TestMaskShortValues(t *testing.T) {
	for _, v := range []string{"4", "404", "true", "False", "null", ""} {
		checkMask(t, [][3]string{
			{"location", "/err?code=" + v + "&lang=ar", "/err?code=" + v + "&lang=ar"},
			{"x-session-state", v, v},
			{"x-debug", `{"access_token":` + v + `}`, `{"access_token":` + v + `}`},
		})
	}
	checkMask(t, [][3]string{
		{"location", "/err?code=4040", "/err?code=***"},
		{"location", "/err?code=S1", "/err?code=***"},
		{"x-otp", "123", "***"},
		{"x-otp", "true", "true"},
		{"x-auth-tokens", "a14998", "***"},
		{"x-auth-tokens", "123456789012", "***"}, {"x-refresh-tokens", "9876543210", "***"}, {"x-access-tokens", "9876543210", "***"},
		{"location", "/a?otp1=123456&otps=123456&otpvalue=123456&footprint=123456", "/a?otp1=***&otps=***&otpvalue=***&footprint=123456"},
		{"cookie", "1", "***"},
		{"location", "/v?otp=123&pwd=123&passcode=123&password=123&reset_code=123", "/v?otp=***&pwd=***&passcode=***&password=***&reset_code=***"},
	})
}

func TestMaskURLs(t *testing.T) {
	const s = fakeSecret
	q := url.QueryEscape
	checkMask(t, [][3]string{
		{"location", "https://app.example.com/cb?code=" + s + "&state=xyz", "https://app.example.com/cb?code=***&state=xyz"},
		{"location", "/cb?lang=ar&access_token=" + s + "#id_token=" + s, "/cb?lang=ar&access_token=***#id_token=***"},
		{"location", "/#/cb?access_token=" + s, "/#/cb?access_token=***"},
		{"location", "/?token==" + s, "/?token=***"},
		{"content-location", "/?token=a " + s, "/?token=***"},
		{"x-oauth-result", "expires=1&session=ab/" + s + "&code=a;b/" + s, "expires=1&session=***&code=***"},
		// 호스트와 포트는 남긴다
		{"location", "https://eyJaaaaaaaa.x.y.example.com:8443/a?token=" + s, "https://eyJaaaaaaaa.x.y.example.com:8443/a?token=***"},
		{"location", "//u:" + s + "@token=a.example.com/b?token=" + s, "//***@token=a.example.com/b?token=***"},
		{"location", "/token=" + s + "/orders/1?a=1", "/token=***/orders/1?a=1"},
		{"location", "/?a=1;token=" + s + "&b=2", "/?a=1;token=***&b=2"},
		{"location", "/?a=1;sid=" + s, "/?a=1;sid=***"},
		{"location", `/?token="` + s + `"`, `/?token="***"`},
		{"location", `/?token='` + s + `'&a=1`, `/?token='***'&a=1`},
		{"location", "myapp:cb?sid=" + s, "myapp:cb?sid=***"},
		// 경로에 붙는 세션
		{"location", "/a;jsessionid=" + s + "?page=2", "/a;jsessionid=***?page=2"},
		{"location", "/a;sid=" + s + "/b?page=2", "/a;sid=***/b?page=2"},
		{"location", "/a;PHPSESSID=" + s, "/a;PHPSESSID=***"},
		// userinfo
		{"location", "https://user:" + s + "@example.com/", "https://***@example.com/"},
		{"location", "https://user:p@" + s + "@example.com/", "https://***@example.com/"},
		{"location", "//user:" + s + "@example.com/", "//***@example.com/"},
		{"location", "https://user:a/" + s + "@example.com/", "https://***@example.com/"},
		{"x-upstream", "a https://user:" + s + "@example.com/ b", "a https://***@example.com/ b"},
		// 안쪽 주소. 가린 자리 말고는 바이트까지 그대로다
		{"location", "/login?next=/cb?code=" + s + "&x=1", "/login?next=/cb?code=***&x=1"},
		{"location", "/login?next=code=" + s + "&x=1", "/login?next=code=***&x=1"},
		{"location", "/login?next=%2fcb%3Fq%3Da%20b%26code%3D" + s + "%26x%3D1&y=2", "/login?next=%2fcb%3Fq%3Da%20b%26code%3D***%26x%3D1&y=2"},
		{"location", "/login?next=" + q("access_token="+s), "/login?next=access_token%3D***"},
		{"location", "/login?next=" + q("/cb?code="+s) + "%ZZ&x=1", "/login?next=%2Fcb%3Fcode%3D***&x=1"},
		{"location", "/login/" + q("https://a.example.com/?code="+s), "/login/" + q("https://a.example.com/?code=") + "***"},
		{"location", "/login?next=" + q("https://u:"+s+"@a.example.com/"), "/login?next=https%3A%2F%2F***%40a.example.com%2F"},
		{"location", "/?j=" + q(`{"token":"a `+s+`"}`), "/?j=%7B%22token%22%3A%22***%22%7D"},
		{"location", "/?n=" + q("/?n="+q("/?n="+q("/?code="+s))), "/?n=" + q("/?n="+q("/?n="+q("/?code="))) + "***"},
		{"location", "/?%74oken=a%26" + s, "/?%74oken=***"},
		// 글에 든 주소
		{"link", "</?n=%3Fcode%3Da%20" + s + ">; rel=next", "</?n=%3Fcode%3D***>; rel=next"},
		{"refresh", "0; url=https://example.com/?token=" + s, "0; url=https://example.com/?token=***"},
		{"refresh", "0; url='/?token=" + s + "'", "0; url='/?token=***'"},
		{"link", `<https://example.com/v1?code=` + s + `&p=2>; rel="next"`, `<https://example.com/v1?code=***&p=2>; rel="next"`},
		{"link", `</v1?code="` + s + `">; rel="next"`, `</v1?code="***">; rel="next"`},
		{"x-urls", "/a?code=" + s + ", /b?code=" + s + "; x", "/a?code=***, /b?code=***; x"},
	})
}

// 풀 수 있는 겹 수보다 깊게 인코딩한 값은 안을 볼 수 없으므로 통째로 가린다.
func TestMaskDeeplyEncodedURL(t *testing.T) {
	in := "/cb?code=" + fakeSecret
	for i := 0; i < 12; i++ {
		in = "/x?n=" + url.QueryEscape(in)
		got := maskHeaderValue("location", "/?m=1&q="+url.QueryEscape(in)+"&z=1")
		if strings.Contains(got, fakeSecret) || !strings.HasPrefix(got, "/?m=1&q=") || !strings.HasSuffix(got, "***&z=1") {
			t.Errorf("depth %d: %s", i+2, got)
		}
	}
}

func TestMaskText(t *testing.T) {
	const s = fakeSecret
	const jwe = "eyJhbGciOiJkaXIifQ..aaaabbbbcccc." + s + ".tagtagtag"
	checkMask(t, [][3]string{
		{"x-user", fakeJWT, "***"},
		{"x-user", "id_" + fakeJWT + " ok", "id_*** ok"},
		{"x-user", jwe, "***"},
		{"x-user", "eyJhbGciOiJBMjU2S1cifQ.a2V5a2V5a2V5.aXZpdml2aXY." + s + ".tagtagtag", "***"},
		{"x-debug", "token=" + s, "token=***"},
		{"x-debug", "a token = " + s + ", b=2", "a token = ***, b=2"},
		{"x-debug", "token=token=" + s, "token=***"},
		{"x-debug", "Bearer " + s, "Bearer ***"},
		{"x-debug", "Authorization: bearer " + s + "==, x", "Authorization: bearer ***, x"},
		{"x-debug", `{"a":"Bearer ` + s + `=","b":1}`, `{"a":"Bearer ***","b":1}`},
		{"x-debug", "Bearer abcdefghijklmnopqrstuvwxyz", "Bearer ***"},
		{"x-debug", "/?h=Bearer%20" + s, "/?h=Bearer%20***"},
		{"x-debug", `{"access_token":"` + s + `","a":1}`, `{"access_token":"***","a":1}`},
		{"x-debug", `{'token': 'a ` + s + `'}`, `{'token': '***'}`},
		{"x-debug", `{\"token\":\"` + s + `\",\"a\":1}`, `{\"token\":\"***\",\"a\":1}`},
		{"x-debug", `{"auth_tokens":["a","` + s + `"],"a":1}`, `{"auth_tokens":***,"a":1}`},
		{"x-debug", `{"token":{"v":"` + s + `"},"a":1}`, `{"token":***,"a":1}`},
		{"x-debug", `token="` + s, "token=***"},
		{"www-authenticate", `Bearer realm="a", token="` + s + `"`, `Bearer realm="a", token="***"`},
		{"link", "</a>; rel=next; token=" + s, "</a>; rel=next; token=***"},
		{"content-disposition", `attachment; filename="token=` + s + `.txt"`, `attachment; filename="token=***"`},
	})
}

// 응답 헤더가 상한을 넘으면 읽다 말고 오류로 끝낸다. 상한 아래는 받는다.
func TestResponseHeaderLimit(t *testing.T) {
	withMask(t, "")
	ok := newFakeMaskTarget(t, http.StatusOK, http.Header{"Set-Cookie": {"a=" + strings.Repeat("x", 512<<10)}}, "ok")
	if h := maskCall(t, Request{Url: ok.URL + "/x", Method: "GET"}, "/").response(t).Headers["set-cookie"]; h != "***" {
		t.Errorf("set-cookie = %.40q", h)
	}
	big := newFakeMaskTarget(t, http.StatusOK, http.Header{"Set-Cookie": {"a=" + strings.Repeat("x", 2<<20)}}, "ok")
	if m := maskCall(t, Request{Url: big.URL + "/x", Method: "GET"}, "/").errorMessage(t); !strings.Contains(m, "server response headers exceeded 1048576 bytes") {
		t.Errorf("message = %.200q", m)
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

// 리다이렉트된 주소에 닿지 못하면 Go 오류가 그 주소를 인용한다. 응답과 서버 로그가 같은 규칙으로 가린다.
func TestRedirectErrorHidesSecret(t *testing.T) {
	withMask(t, "")
	const s = fakeSecret
	for _, c := range [][2]string{
		{"http://127.0.0.1:1/cb?code=" + s + "&lang=ar", `Get "http://127.0.0.1:1/cb?code=***&lang=ar": dial tcp 127.0.0.1:1`},
		{"http://127.0.0.1:1/?sid=" + s, "?sid=***"},
		{"http://127.0.0.1:1/?ticket=" + s, "?ticket=***"},
		{"http://127.0.0.1:1/?SAMLResponse=" + s, "?SAMLResponse=***"},
		{"http://127.0.0.1:1/?key=" + s, "?key=***"},
		{"http://127.0.0.1:1/?a=1;token=" + s, "?a=1;token=***"},
		{"http://127.0.0.1:1/a;jsessionid=" + s, ";jsessionid=***"},
		{"http://127.0.0.1:1/?n=%2F%3Fcode%3D" + s, "?n=%2F%3Fcode%3D***"},
		{"http://127.0.0.1:1/?j=" + fakeJWT, "?j=***"},
		{"myapp:cb?sid=" + s, `Get "myapp:cb?sid=***": unsupported protocol scheme "myapp"`},
		{"http://[::1/cb?code=" + s, "failed to parse Location header"},
	} {
		target := newFakeMaskTarget(t, http.StatusFound, http.Header{"Location": {c[0]}}, "")
		r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET"}, "/")
		if message := r.errorMessage(t); !strings.Contains(message, c[1]) {
			t.Errorf("%s: message = %q, want %q", c[0], message, c[1])
		}
		if out := r.raw + r.logs + r.audit + r.siem; strings.Contains(out, s) || strings.Contains(out, "eyJ") {
			t.Errorf("%s: secret in response or logs: %s", c[0], out)
		}
	}
}

// 호출자가 보낸 주소도 기록에서는 같은 규칙으로 가린다. 해석하지 못한 주소도 같다.
func TestAuditURLUsesTheSameRule(t *testing.T) {
	for in, want := range map[string]string{
		"http://a.example.com/x;sid=" + fakeSecret + "?ticket=" + fakeSecret + "&code=404&page_token=p-1234#t": "http://a.example.com/x;sid=***?code=404&page_token=p-1234&ticket=%2A%2A%2A",
		"http://u:p@a.example.com/%zz?a=1":   "http://***@a.example.com/%zz",
		"http://u:a/" + fakeSecret + "@h/?a": "http://h/?a=",
	} {
		if got, _ := maskAuditURL(in, maxMaskBytes); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	withMask(t, "")
	r := maskCall(t, Request{Url: "http://a.example.com:x/?token=" + fakeSecret, Method: "GET"}, "/")
	if m := r.errorMessage(t); !strings.Contains(m, "Invalid URL") || strings.Contains(m+r.logs, fakeSecret) {
		t.Errorf("message %q, logs %s", m, r.logs)
	}
}

// 호출자는 비밀 값처럼 생긴 호스트로 목적지를 기록에서 지울 수 없다. 실제로 부른 호스트가 Audit, SIEM, 텍스트 로그에 남는다.
func TestAuditKeepsTargetHost(t *testing.T) {
	withMask(t, "")
	var got string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Host }))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	old := targetTransport
	defer func() { targetTransport = old }()
	targetTransport = old.Clone()
	targetTransport.Proxy = http.ProxyURL(proxyURL)
	for _, host := range []string{"eyJaaaaaaaa.x.y.other.example.com", "eyJaaaaaaaa.x.y.z.other.example.com:8080", "token=abc.example.com", "a;sid=abcd.example.com", "a&code=abcd.example.com", "bearer-abcd1234.example.com"} {
		for _, user := range []string{"", "u:" + fakeSecret + "@"} {
			r := maskCall(t, Request{Url: "http://" + user + host + "/a?token=" + fakeSecret, Method: "GET"}, "/")
			r.response(t)
			name := strings.TrimSuffix(host, ":8080")
			a, _ := r.auditFields(t)
			if got != host || a["host"] != name || a["url"] != "http://"+host+"/a?token=%2A%2A%2A" || siemFields(t, r.siem)["target"] != name {
				t.Errorf("sent to %q\naudit %s\nsiem %s", got, r.audit, r.siem)
			}
			if !strings.Contains(r.logs, "to http://"+host+"/a?token=%2A%2A%2A") || strings.Contains(r.logs+r.audit+r.siem, fakeSecret) {
				t.Errorf("logs %s", r.logs)
			}
		}
	}
	// 거부한 목적지도 같다
	bannedDests = append(bannedDests, "eyJaaaaaaaa.x.y.banned.example.com")
	defer func() { bannedDests = bannedDests[:len(bannedDests)-1] }()
	r := maskCall(t, Request{Url: "https://eyJaaaaaaaa.x.y.banned.example.com/a", Method: "GET"}, "/")
	if a, _ := r.auditFields(t); a["result"] != "denied_destination" || a["host"] != "eyJaaaaaaaa.x.y.banned.example.com" {
		t.Errorf("audit %s", r.audit)
	}
}

// 앞단 프록시가 CONNECT 를 거절하면 표준 문구나 상태 코드가 보인다. 표준이 아닌 문구는 내보내지 않는다.
func TestProxyRefusal(t *testing.T) {
	withMask(t, "")
	for status, want := range map[string]string{"403 Forbidden": "403", "502 Bad Gateway": "502", "504 Gateway Time-out": "504", "407 Proxy Authentication Required": "407",
		"403 Filtered " + fakeSecret: "403", "503 upstream down": "503", "201 Created": "201", "302 Found": "302"} {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeRawStatus(w, status, "text/plain", "") }))
		proxyURL, _ := url.Parse(proxy.URL)
		old := targetTransport
		targetTransport = old.Clone()
		targetTransport.Proxy = http.ProxyURL(proxyURL)
		r := maskCall(t, Request{Url: "https://a.example.com/x", Method: "GET"}, "/")
		targetTransport = old
		proxy.Close()
		if m := r.errorMessage(t); !strings.HasSuffix(m, ": proxy answered "+want+" to CONNECT") || strings.Contains(r.logs, fakeSecret) {
			t.Errorf("%s: message %q, logs %s", status, m, r.logs)
		}
	}
}

func TestInvalidMethodError(t *testing.T) {
	withMask(t, "")
	if m := maskCall(t, Request{Url: "http://a.example.com/x", Method: "GE T"}, "/").errorMessage(t); !strings.HasSuffix(m, "invalid method") {
		t.Errorf("message = %q", m)
	}
}

// 깨진 HTTP 응답을 인용하는 오류는 아는 문구까지만 응답과 로그에 나간다.
func TestBrokenResponseErrorHidesSecret(t *testing.T) {
	withMask(t, "")
	const s = fakeSecret
	for _, c := range [][2]string{
		{"Set-Cookie: SID=" + s + "\r\n\r\n", "malformed HTTP"},
		{"HTTP/1.1 " + s + "\r\n\r\n", "malformed HTTP"},
		{s + "/1.1 200 OK\r\n\r\n", "malformed HTTP"},
		{"HTTP/1.1 200 OK\r\nContent-Length: " + s + "\r\n\r\n", "bad Content-Length"},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + s + "\r\n\r\n", "unsupported transfer encoding"},
		{"HTTP/1.1 200 OK\r\n" + s + "\r\n\r\n", "malformed MIME header"},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + s + "\r\n\r\n", "Request failed"}, // 본문 뒤의 trailer
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = http.ReadRequest(bufio.NewReader(conn))
			_, _ = io.WriteString(conn, c[0])
			_ = conn.Close()
		}()
		r := maskCall(t, Request{Url: "http://" + ln.Addr().String() + "/x", Method: "GET"}, "/")
		_ = ln.Close()
		if m := r.errorMessage(t); !strings.Contains(m, c[1]) || strings.Contains(r.raw+r.logs, s) {
			t.Errorf("%q: message %q, logs %s", c[0], m, r.logs)
		}
	}
}

func TestUpstreamCause(t *testing.T) {
	for _, m := range []string{"EOF", "unexpected EOF", "context deadline exceeded (Client.Timeout exceeded while awaiting headers)", "stopped after 10 redirects",
		`unsupported protocol scheme "ftp"`, "http: no Host in request URL", "http: server gave HTTP response to HTTPS client", "http: server closed idle connection",
		"net/http: TLS handshake timeout", "net/http: HTTP/1.x transport connection broken: unexpected EOF", "net/http: timeout awaiting response headers", "net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)",
		"net/http: server response headers exceeded 1048576 bytes; aborted", "read limit of 1048576 bytes exhausted", "proxy answered 403 to CONNECT",
		`net/http: invalid header field value for "X-A"`, "stream error: stream ID 1; INTERNAL_ERROR", "stream error: stream ID 3; INTERNAL_ERROR; received from peer", "connection error: FLOW_CONTROL_ERROR", "tls: handshake failure", "missing ']' in host"} {
		if got := upstreamCause(errors.New(m)).Error(); got != m {
			t.Errorf("%q became %q", m, got)
		}
	}
	for in, want := range map[string]string{
		"something new " + fakeSecret:                              "connection or protocol error",
		"EOF " + fakeSecret:                                        "connection or protocol error",
		`http2: server sent GOAWAY; debug="` + fakeSecret + `"`:    "server sent GOAWAY",
		`tls: unexpected "` + fakeSecret + `"`:                     "connection or protocol error",
		`unsupported protocol scheme "` + fakeSecret + ` "`:        "connection or protocol error",
		`invalid port ":` + fakeSecret + `" after host`:            "invalid port",
		`net/http: invalid header field name "` + fakeSecret + `:`: "invalid header field",
	} {
		if got := upstreamCause(errors.New(in)).Error(); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	for _, q := range []string{"failed to parse Location header", "malformed MIME header", "malformed HTTP response", "malformed HTTP status code", "malformed HTTP version",
		"bad Content-Length", "multiple Content-Length headers", "unsupported transfer encoding", "malformed chunked encoding", "too many transfer encodings", "response header list larger than advertised limit", "invalid method",
		"invalid header field", "server sent GOAWAY", "http2: client connection lost", "missing Location header", "Client.Timeout exceeded", "invalid port", "invalid userinfo",
		"invalid URL escape", "invalid character", "invalid control character in URL", "missing protocol scheme", "first path segment in URL cannot contain colon"} {
		if got := upstreamCause(errors.New("x: " + q + " " + fakeSecret)).Error(); got != q {
			t.Errorf("%q became %q", q, got)
		}
	}
	cert := &tls.CertificateVerificationError{Err: errors.New(`x509: signed by "Example CA"`)}
	if got := upstreamCause(cert).Error(); got != cert.Error() {
		t.Errorf("certificate: %q", got)
	}
	proxied := &net.OpError{Op: "proxyconnect", Net: "tcp", Err: errors.New("odd " + fakeSecret)}
	if got := upstreamCause(proxied).Error(); got != "proxyconnect tcp: connection or protocol error" {
		t.Errorf("proxyconnect: %q", got)
	}
	dns := &net.DNSError{Err: "no such host", Name: "a.example.com", IsNotFound: true}
	if got := upstreamCause(dns).Error(); got != dns.Error() {
		t.Errorf("dns: %q", got)
	}
}

// 가리지 않는 호출의 사유 문구도 대상이 쓰는 글이라 토큰류의 값을 가린다.
func TestStatusTextHidesSecret(t *testing.T) {
	withMask(t, "")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeRawStatus(w, "200 Fine token="+fakeSecret, "text/plain", "x")
	}))
	defer target.Close()
	if got := maskCall(t, Request{Url: target.URL + "/x", Method: "GET"}, "/").response(t).StatusText; got != "Fine token=***" {
		t.Errorf("statusText = %q", got)
	}
}

func TestStandardLogFilter(t *testing.T) {
	var buf bytes.Buffer
	l := log.New(standardLogFilter{&buf}, "", 0)
	l.Printf("Unsolicited response received on idle HTTP channel starting with %q; err=%v", "Set-Cookie: SID="+fakeSecret, nil)
	l.Print("listening")
	if _, ok := log.Writer().(standardLogFilter); !ok {
		t.Errorf("setupLoggers did not install the filter: %T", log.Writer())
	}
	if got := buf.String(); got != "Unsolicited response received on idle HTTP channel\nlistening\n" {
		t.Errorf("log = %q", got)
	}
}

// 상한을 넘는 값은 자세히 읽지 않는다. 주소는 스킴과 호스트만 남는다.
func TestMaskLongValues(t *testing.T) {
	const s = fakeSecret
	pad := strings.Repeat("a", maxMaskBytes)
	fits := "https://h.example.com/" + pad[:maxMaskBytes-len("https://h.example.com/")]
	checkMask(t, [][3]string{
		{"location", fits, fits},
		{"location", "/token=" + s + "/a/token=" + s + "/b?u=/token=" + s, "/token=***/a/token=***/b?u=/token=***"},
		{"location", fits + "a", "https://h.example.com/***"},
		{"location", "https://u:" + s + "@h.example.com:8443?a=" + pad, "https://***@h.example.com:8443/***"},
		{"location", "//h.example.com#" + pad, "//h.example.com/***"},
		{"location", "/cb?" + s + pad, "***"},
		{"location", "https://" + pad + "/x", "https://" + strings.Repeat("a", maxHostBytes) + "***/***"},
		{"location", pad + "://h.example.com/x", "***"},
		{"x-a", pad, pad}, {"x-a", pad + "a", "***"}, {"etag", pad + "a", "***"},
		{"set-cookie", "a=" + pad[2:], "a=***"}, {"set-cookie", "a=" + pad, "***"},
	})
	if got := cutLongURL(fits, len(fits)); got != fits {
		t.Errorf("url at the limit = %.60q", got)
	}
	if got := maskSecretText(pad+" "+s, false); got != "***" {
		t.Errorf("text = %.60q", got)
	}
}

// 감사 기록과 텍스트 로그는 긴 주소에서도 어디를 불렀는지 남긴다. 인증 전에는 더 짧게 읽는다.
func TestAuditLongURL(t *testing.T) {
	withMask(t, "")
	old := accessToken
	accessToken = "right"
	defer func() { accessToken = old }()
	target := newFakeMaskTarget(t, http.StatusOK, nil, "ok")
	for _, c := range []struct {
		token         string
		n             int
		proxying, all bool // 인증 전의 줄과 Audit 줄에 주소 전체가 남는지
	}{{"wrong", 1000, true, true}, {"wrong", maxUnauthenticatedURLBytes, false, false}, {"right", 1000, true, true},
		{"right", maxUnauthenticatedURLBytes, false, true}, {"right", maxMaskBytes, false, false}} {
		full := target.URL + "/" + strings.Repeat("p", c.n)
		want := func(whole bool) string {
			if whole {
				return full
			}
			return target.URL + "/***"
		}
		r := maskCall(t, Request{Url: full, Method: "GET", AccessToken: c.token}, "/")
		a, _ := r.auditFields(t)
		if a["host"] != "127.0.0.1" || a["url"] != want(c.all) || siemFields(t, r.siem)["target"] != "127.0.0.1" {
			t.Errorf("%s %d: audit %.300s", c.token, c.n, r.audit)
		}
		if !strings.Contains(r.logs, "Proxying GET request from 192.0.2.1:1234 to "+want(c.proxying)+"\n") {
			t.Errorf("%s %d: logs %.600s", c.token, c.n, r.logs)
		}
	}
}

// 호스트는 퍼센트로 적으면 길어지고, Go 는 연결할 때 이름을 정리해 짧은 호스트로 붙는다. 주소가 길어도 붙은 곳은 기록에 남아야 한다.
func TestAuditLongHost(t *testing.T) {
	withMask(t, "")
	sent := ""
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sent = r.Host; r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	old := targetTransport
	defer func() { targetTransport = old }()
	targetTransport = old.Clone()
	targetTransport.Proxy = http.ProxyURL(proxyURL)
	const name = "hidden.example.com"
	hyphens := (maxTargetHostBytes - len(name)) / 2 // soft hyphen 은 2바이트이고 연결할 때 지워진다
	for _, c := range []struct {
		scheme, host string
		called       bool
	}{
		{"http", strings.Repeat("%EF%BD%81", 40) + "." + name, true},
		{"http", strings.Repeat("%C3%A9", 50) + "." + strings.Repeat("%C3%A9", 50) + "." + name, true},
		{"https", strings.Repeat("%F0%9D%90%80", 50) + "." + name, true},
		{"https", strings.Repeat("%C2%AD", hyphens) + name, true},
		{"https", strings.Repeat("%C2%AD", hyphens+1) + name, false},
		{"https", strings.Repeat("%C2%AD", 20000) + name, false},
	} {
		for _, n := range []int{10, maxUnauthenticatedURLBytes, maxMaskBytes} {
			sent = ""
			r := maskCall(t, Request{Url: c.scheme + "://" + c.host + "/" + strings.Repeat("p", n), Method: "GET"}, "/")
			if called := sent != ""; called != c.called || called && !strings.Contains(sent, name) {
				t.Errorf("%.40s (%d bytes) %d: sent to %.80q", c.host, len(c.host), n, sent)
			}
			if !c.called {
				if m := r.errorMessage(t); !strings.HasSuffix(m, "host is too long") {
					t.Errorf("message = %.200q", m)
				}
				continue
			}
			a, _ := r.auditFields(t)
			for where, got := range map[string]interface{}{"audit host": a["host"], "audit url": a["url"], "siem target": siemFields(t, r.siem)["target"]} {
				if !strings.Contains(got.(string), name) {
					t.Errorf("%.40s (%d bytes) %d: %s = %.200q", c.host, len(c.host), n, where, got)
				}
			}
			for _, line := range []string{"Proxying GET request from", "Sending proxied request to"} {
				i := strings.Index(r.logs, line)
				if i < 0 || !strings.Contains(strings.SplitN(r.logs[i:], "\n", 2)[0], name) {
					t.Errorf("%.40s (%d bytes) %d: no host in the %q line", c.host, len(c.host), n, line)
				}
			}
		}
	}
}
