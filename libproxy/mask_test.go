package libproxy

// [wasl] 응답 본문 마스킹 검증. 대상 API 와 마스킹 서비스는 httptest 가짜를 쓴다. 본문의 표식(maskMarker)은 지어낸 값이다.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	maskMarker      = "zq7marker@example.com" // 대상 본문에 넣는 표식. 가린 결과나 오류 응답에 남으면 안 된다
	maskReplacement = "[EMAIL]"
	maskTestKey     = "fake-key-7Hq2Lw9Pz" // 지어낸 호출자 키. 마스킹 호출의 Authorization 말고는 어디에도 나오면 안 된다
)

// fakeMaskTarget 은 정해 둔 응답을 돌려주는 대상 API 다. 마지막 요청의 Authorization 을 남긴다.
type fakeMaskTarget struct {
	*httptest.Server
	calls int32
	mu    sync.Mutex
	auth  []string
}

func newFakeMaskTarget(t *testing.T, status int, hdr http.Header, body string) *fakeMaskTarget {
	t.Helper()
	f := &fakeMaskTarget{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.calls, 1)
		f.mu.Lock()
		f.auth = r.Header.Values("Authorization")
		f.mu.Unlock()
		w.Header()["Date"] = nil // 응답을 두 번 비교할 때 달라지지 않게
		for k, v := range hdr {
			w.Header()[k] = v
		}
		if body != "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeMaskTarget) count() int { return int(atomic.LoadInt32(&f.calls)) }

func (f *fakeMaskTarget) lastAuth() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.auth
}

// maskSeen 은 가짜 마스킹 서비스가 받은 요청이다.
type maskSeen struct {
	method, path, profile, contentType string
	contentEncoding                    []string
	body                               string
	authorization                      []string
}

// fakeMasker 는 가짜 마스킹 서비스다. reply 가 응답을 정한다.
type fakeMasker struct {
	*httptest.Server
	mu    sync.Mutex
	calls int
	seen  maskSeen
}

func newFakeMasker(t *testing.T, reply func(w http.ResponseWriter, r *http.Request, body []byte)) *fakeMasker {
	t.Helper()
	m := &fakeMasker{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.calls++
		m.seen = maskSeen{r.Method, r.URL.Path, r.URL.Query().Get("profile"), r.Header.Get("Content-Type"),
			r.Header.Values("Content-Encoding"), string(body), r.Header.Values("Authorization")}
		m.mu.Unlock()
		reply(w, r, body)
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *fakeMasker) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *fakeMasker) last() maskSeen {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen
}

func maskReplyError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"`+code+`","message":"fake masking service error"}`)
}

// maskLikeService 는 마스킹 서비스의 계약대로 답한다. 표식을 가리고 X-PII-* 를 단다.
// JSON · 글이 아닌 타입, Content-Type 없음, Content-Encoding 이 있는 본문은 415 다.
func maskLikeService(w http.ResponseWriter, r *http.Request, body []byte) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	mediaType := strings.TrimSpace(strings.Split(ct, ";")[0])
	switch {
	case r.Method != http.MethodPost || r.URL.Path != "/v1/mask":
		maskReplyError(w, http.StatusNotFound, "not_found")
	case len(r.Header.Values("Content-Encoding")) > 0:
		maskReplyError(w, http.StatusUnsupportedMediaType, "unsupported_content_encoding")
	case mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") && !strings.HasPrefix(mediaType, "text/"):
		maskReplyError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
	default:
		n := strings.Count(string(body), maskMarker)
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.Header().Set("X-PII-Profile", r.URL.Query().Get("profile"))
		w.Header().Set("X-PII-Masked-Total", strconv.Itoa(n))
		if n > 0 {
			w.Header().Set("X-PII-Masked", "email="+strconv.Itoa(n))
		}
		_, _ = io.WriteString(w, strings.ReplaceAll(string(body), maskMarker, maskReplacement))
	}
}

// maskLikeServiceWithKey 는 인증을 켠 마스킹 서비스다. Authorization: Bearer <key> 가 아니면 401 과 WWW-Authenticate: Bearer 로 답한다.
func maskLikeServiceWithKey(key string) func(w http.ResponseWriter, r *http.Request, body []byte) {
	return func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.Header().Set("WWW-Authenticate", "Bearer")
			maskReplyError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		maskLikeService(w, r, body)
	}
}

// withMask 는 마스킹 주소를 붙이고(키와 기본 프로필은 없음) 테스트가 끝나면 되돌린다. 빈 문자열이면 마스킹이 꺼진 배포다.
func withMask(t *testing.T, base string) {
	t.Helper()
	t.Setenv("PROXYSCOTCH_ALLOW_LOOPBACK_TARGETS", "true") // 가짜 대상이 127.0.0.1 이다
	oldURL, oldTimeout, oldToken, oldDefault, oldNames := maskURL, maskTimeout, maskToken, maskDefault, maskNames
	maskURL, maskTimeout, maskToken, maskDefault, maskNames = base, 6*time.Second, "", "", false
	t.Cleanup(func() {
		maskURL, maskTimeout, maskToken, maskDefault, maskNames = oldURL, oldTimeout, oldToken, oldDefault, oldNames
	})
}

// maskResult 는 프록시 호출 한 번의 결과다. 응답 원문, Audit 줄 원문, SIEM 줄 원문, 텍스트 로그를 담는다.
type maskResult struct {
	code  int
	raw   string
	audit string
	siem  string
	logs  string
}

func maskCall(t *testing.T, req Request, path string) maskResult {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return maskCallRaw(t, string(body), path)
}

// maskCallRaw 는 프록시 요청 JSON 을 그대로 보낸다.
func maskCallRaw(t *testing.T, body string, path string) maskResult {
	t.Helper()
	return maskCallMethod(t, "POST", body, path)
}

// maskCallMethod 는 method 와 본문을 정해 프록시를 부른다.
func maskCallMethod(t *testing.T, method, body, path string) maskResult {
	t.Helper()
	var auditBuf, siemBuf, logBuf bytes.Buffer
	oa, osi, oi, oe, od := auditOut, siemOut, InfoLogger, ErrorLogger, DebugLogger
	auditOut, siemOut = log.New(&auditBuf, "", 0), log.New(&siemBuf, "", 0)
	InfoLogger, ErrorLogger, DebugLogger = log.New(&logBuf, "INFO: ", 0), log.New(&logBuf, "ERROR: ", 0), log.New(&logBuf, "DEBUG: ", 0)
	defer func() { auditOut, siemOut, InfoLogger, ErrorLogger, DebugLogger = oa, osi, oi, oe, od }()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Origin", "validorigin1.com")
	r.Header.Set("X-Forwarded-Email", "dev@example.com")
	w := httptest.NewRecorder()
	proxyHandler(w, r)
	return maskResult{code: w.Code, raw: w.Body.String(), audit: strings.TrimSpace(auditBuf.String()),
		siem: strings.TrimSpace(siemBuf.String()), logs: logBuf.String()}
}

// response 는 성공한 프록시 응답을 푼다.
func (r maskResult) response(t *testing.T) Response {
	t.Helper()
	var resp Response
	if err := json.Unmarshal([]byte(r.raw), &resp); err != nil || !resp.Success {
		t.Fatalf("want a proxied response, got %s", r.raw)
	}
	return resp
}

// errorMessage 는 프록시 오류 봉투({"success":false,"data":{"message":"..."}}, HTTP 200)를 풀어 문구를 돌려준다.
// 봉투에 다른 키가 있으면 실패다 - 대상 응답의 어떤 부분도 실리면 안 된다.
func (r maskResult) errorMessage(t *testing.T) string {
	t.Helper()
	if r.code != http.StatusOK {
		t.Errorf("error envelope status = %d, want 200 like other proxy errors", r.code)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.raw), &env); err != nil {
		t.Fatalf("error body is not JSON: %s", r.raw)
	}
	var data map[string]string
	if len(env) != 2 || string(env["success"]) != "false" || json.Unmarshal(env["data"], &data) != nil || len(data) != 1 {
		t.Fatalf("want only success=false and data.message, got %s", r.raw)
	}
	return data["message"]
}

// auditFields 는 Audit 줄 하나를 풀고, 키 순서를 함께 돌려준다.
func (r maskResult) auditFields(t *testing.T) (map[string]interface{}, []string) {
	t.Helper()
	lines := strings.Split(r.audit, "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("want 1 audit line, got %q", r.audit)
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil {
		t.Fatalf("audit line is not JSON: %s", lines[0])
	}
	dec := json.NewDecoder(strings.NewReader(lines[0]))
	var keys []string
	_, _ = dec.Token() // {
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var v json.RawMessage
		_ = dec.Decode(&v)
	}
	return m, keys
}

// assertNoTargetBody 는 응답 · 기록 어디에도 대상 본문(원문 또는 base64)이 없는지 본다.
func (r maskResult) assertNoTargetBody(t *testing.T, targetBody string) {
	t.Helper()
	enc := base64.RawStdEncoding.EncodeToString([]byte(targetBody))
	for where, s := range map[string]string{"response": r.raw, "audit line": r.audit, "siem line": r.siem, "logs": r.logs} {
		if strings.Contains(s, "zq7marker") || strings.Contains(s, enc) {
			t.Errorf("%s leaks the target body: %s", where, s)
		}
	}
}

const (
	maskJSONBody = `{"user":{"id":7,"email":"` + maskMarker + `"},"note":"fictional"}`
	maskTextBody = "Contact " + maskMarker + " for the fictional order 1001."
)

func TestMaskNotRequestedIsUnchanged(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}, "X-Pii-Masked-Total": {"5"}}, maskJSONBody)
	var raws []string
	for _, base := range []string{"", m.URL} {
		withMask(t, base)
		// mask 필드가 없을 때와 빈 문자열일 때
		for _, body := range []string{`{"method":"GET","url":"` + target.URL + `/x"}`, `{"method":"GET","url":"` + target.URL + `/x","mask":""}`} {
			r := maskCallRaw(t, body, "/")
			resp := r.response(t)
			if resp.Data != maskJSONBody {
				t.Errorf("mask URL %q: body changed: %s", base, resp.Data)
			}
			if resp.Headers["x-pii-masked-total"] != "5" || resp.Headers["x-pii-profile"] != "" {
				t.Errorf("mask URL %q: headers changed without mask: %v", base, resp.Headers)
			}
			a, _ := r.auditFields(t)
			if _, ok := a["mask_profile"]; ok {
				t.Errorf("audit line has mask_profile without mask: %s", r.audit)
			}
			if _, ok := a["masked_total"]; ok {
				t.Errorf("audit line has masked_total without mask: %s", r.audit)
			}
			raws = append(raws, r.raw)
		}
	}
	for _, raw := range raws[1:] {
		if raw != raws[0] {
			t.Errorf("response differs with PROXYSCOTCH_MASK_URL set:\n%s\n%s", raws[0], raw)
		}
	}
	if m.count() != 0 {
		t.Errorf("masking service called %d times for calls without mask", m.count())
	}
}

func TestMaskJSONAndText(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMask(t, m.URL)
	for _, c := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"json", "application/json; charset=utf-8", maskJSONBody, http.StatusOK},
		{"problem+json", "application/problem+json", maskJSONBody, http.StatusOK},
		{"text", "text/plain; charset=utf-8", maskTextBody, http.StatusOK},
		{"target error status", "application/json", maskJSONBody, http.StatusNotFound},
	} {
		for _, binary := range []bool{false, true} {
			t.Run(c.name+" wantsBinary="+strconv.FormatBool(binary), func(t *testing.T) {
				target := newFakeMaskTarget(t, c.status, http.Header{"Content-Type": {c.contentType}, "X-Request-Id": {"fixed-1"}}, c.body)
				r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", WantsBinary: binary, Mask: "log"}, "/")
				resp := r.response(t)
				want := strings.ReplaceAll(c.body, maskMarker, maskReplacement)
				got := resp.Data
				if binary {
					b, err := base64.RawStdEncoding.DecodeString(resp.Data)
					if err != nil || !resp.IsBinary {
						t.Fatalf("wantsBinary: data is not base64 (isBinary=%v): %v", resp.IsBinary, err)
					}
					got = string(b)
				}
				if got != want {
					t.Errorf("data = %q, want %q", got, want)
				}
				if resp.Status != c.status {
					t.Errorf("status = %d, want %d", resp.Status, c.status)
				}
				for k, v := range map[string]string{"x-pii-profile": "log", "x-pii-masked-total": "1", "x-pii-masked": "email=1",
					"content-length": strconv.Itoa(len(want)), "content-type": c.contentType, "x-request-id": "fixed-1"} {
					if resp.Headers[k] != v {
						t.Errorf("header %s = %q, want %q", k, resp.Headers[k], v)
					}
				}
				seen := m.last()
				if seen.method != http.MethodPost || seen.path != "/v1/mask" || seen.profile != "log" || seen.contentType != c.contentType || seen.body != c.body {
					t.Errorf("masking request = %+v", seen)
				}
				r.assertNoTargetBody(t, c.body)
			})
		}
	}
}

func TestMaskOnCLIPath(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMask(t, m.URL)
	now := time.Now()
	withPAT(t, &fakePATs{owners: map[string]*patOwner{strings.TrimPrefix(testPATGood, "pat-"): goodOwner(now, 30)}}, now)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", AccessToken: testPATGood, Mask: "extended"}, "/cli")
	if resp := r.response(t); resp.Data != strings.ReplaceAll(maskJSONBody, maskMarker, maskReplacement) || resp.Headers["x-pii-profile"] != "extended" {
		t.Errorf("CLI path: %s", r.raw)
	}
	if m.last().profile != "extended" {
		t.Errorf("profile sent = %q", m.last().profile)
	}
}

// maskFailure 는 마스킹이 실패하는 경우 하나다.
type maskFailure struct {
	name        string
	contentType string
	mask        string
	reply       func(w http.ResponseWriter, r *http.Request, body []byte) // 가짜 마스킹 서비스의 응답
	maskURL     string                                                    // 비어 있으면 가짜 서비스 주소, "-" 이면 마스킹이 꺼진 배포
	timeout     time.Duration
	message     string
	targetCalls int
}

func TestMaskFailuresNeverReturnTheBody(t *testing.T) {
	redirectTo := newFakeMaskTarget(t, http.StatusOK, nil, "redirected")
	cases := []maskFailure{
		{name: "mask URL not set", contentType: "application/json", mask: "log", maskURL: "-",
			message: "(Proxy Error) Masking is not enabled on this proxy.", targetCalls: 0},
		{name: "invalid profile upper case", contentType: "application/json", mask: "LOG", reply: maskLikeService,
			message: "(Proxy Error) Invalid mask profile; use 1-32 characters of a-z, 0-9, _ and -.", targetCalls: 0},
		{name: "invalid profile characters", contentType: "application/json", mask: "../log?x=1", reply: maskLikeService,
			message: "(Proxy Error) Invalid mask profile; use 1-32 characters of a-z, 0-9, _ and -.", targetCalls: 0},
		{name: "invalid profile too long", contentType: "application/json", mask: strings.Repeat("a", 33), reply: maskLikeService,
			message: "(Proxy Error) Invalid mask profile; use 1-32 characters of a-z, 0-9, _ and -.", targetCalls: 0},
		{name: "connection refused", contentType: "application/json", mask: "log", maskURL: "http://127.0.0.1:1", // 아무것도 듣지 않는 포트
			message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "timeout", contentType: "application/json", mask: "log", timeout: 100 * time.Millisecond,
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second): // 시간 상한이 없으면 늦게라도 가린 본문을 받아 성공해 버린다
					maskLikeService(w, r, body)
				}
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "415 binary response", contentType: "image/png", mask: "log", reply: maskLikeService,
			message: "(Proxy Error) Masking failed: unsupported_media_type", targetCalls: 1},
		{name: "415 no content type", contentType: "", mask: "log", reply: maskLikeService,
			message: "(Proxy Error) Masking failed: unsupported_media_type", targetCalls: 1},
		{name: "500", contentType: "application/json", mask: "log",
			reply:   func(w http.ResponseWriter, r *http.Request, body []byte) { maskReplyError(w, 500, "internal") },
			message: "(Proxy Error) Masking failed: internal", targetCalls: 1},
		{name: "503", contentType: "application/json", mask: "log",
			reply:   func(w http.ResponseWriter, r *http.Request, body []byte) { maskReplyError(w, 503, "busy") },
			message: "(Proxy Error) Masking failed: busy", targetCalls: 1},
		{name: "413 body too large", contentType: "application/json", mask: "log",
			reply:   func(w http.ResponseWriter, r *http.Request, body []byte) { maskReplyError(w, 413, "body_too_large") },
			message: "(Proxy Error) Masking failed: body_too_large", targetCalls: 1},
		{name: "401 without a key", contentType: "application/json", mask: "log", reply: maskLikeServiceWithKey(maskTestKey),
			message: "(Proxy Error) Masking failed: unauthorized (401)", targetCalls: 1},
		{name: "401 without an error body", contentType: "application/json", mask: "log",
			reply:   func(w http.ResponseWriter, r *http.Request, body []byte) { w.WriteHeader(http.StatusUnauthorized) },
			message: "(Proxy Error) Masking failed: unauthorized (401)", targetCalls: 1},
		{name: "error code that is not a name", contentType: "application/json", mask: "log",
			reply:   func(w http.ResponseWriter, r *http.Request, body []byte) { maskReplyError(w, 400, maskMarker) },
			message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "error without JSON body", contentType: "application/json", mask: "log",
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				w.WriteHeader(502)
				_, _ = w.Write(body) // 잘못 만든 서비스가 본문을 되돌려 주어도 내보내지 않는다
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "profile mismatch", contentType: "application/json", mask: "log",
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				w.Header().Set("X-PII-Profile", "extended")
				w.Header().Set("X-PII-Masked-Total", "0")
				_, _ = w.Write(body)
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "profile header missing", contentType: "application/json", mask: "log",
			reply:   func(w http.ResponseWriter, r *http.Request, body []byte) { _, _ = w.Write(body) },
			message: "(Proxy Error) Masking failed.", targetCalls: 1},
		// X-PII-Profile 은 정확히 한 번이어야 한다. 첫 값만 보면 맞는 값 뒤에 다른 값이 와도 통과해 버린다
		{name: "profile header twice, the right one first", contentType: "application/json", mask: "log",
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				w.Header()["X-Pii-Profile"] = []string{"log", "none"}
				w.Header().Set("X-PII-Masked-Total", "0")
				_, _ = w.Write(body)
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "profile header twice, both right", contentType: "application/json", mask: "log",
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				w.Header()["X-Pii-Profile"] = []string{"log", "log"}
				w.Header().Set("X-PII-Masked-Total", "0")
				_, _ = w.Write(body)
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "redirect is not followed", contentType: "application/json", mask: "log",
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				http.Redirect(w, r, redirectTo.URL+"/elsewhere", http.StatusTemporaryRedirect)
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
		// X-PII-Passthrough 도 X-PII-Profile 처럼 없거나 정확히 한 번 true · false 여야 한다. 아니면 받은 본문이 원문인지 알 수 없다
		{name: "passthrough header twice, false first", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough("false", "true"), message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "passthrough header twice, true first", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough("true", "false"), message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "passthrough header twice, both true", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough("true", "true"), message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "passthrough header upper case", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough("TRUE"), message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "passthrough header 1", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough("1"), message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "passthrough header empty", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough(""), message: "(Proxy Error) Masking failed.", targetCalls: 1},
		{name: "passthrough header true, false in one value", contentType: "application/json", mask: "log",
			reply: maskReplyPassthrough("true, false"), message: "(Proxy Error) Masking failed.", targetCalls: 1},
	}
	// 대상 API 를 부른 뒤의 실패는 PROXYSCOTCH_MASK_DEFAULT 로 가리는 호출(mask 없음)에서도 같아야 한다.
	// 대상을 부르기 전의 실패(형식이 틀린 프로필, 마스킹이 꺼져 있음)는 기본 프로필이 있으면 시작할 때 막힌다(TestMaskDefaultRefusesStart).
	for _, c := range cases {
		for _, viaDefault := range []bool{false, true} {
			if viaDefault && c.targetCalls == 0 {
				continue
			}
			name := c.name
			if viaDefault {
				name += " via PROXYSCOTCH_MASK_DEFAULT"
			}
			t.Run(name, func(t *testing.T) { maskFailureCase(t, c, viaDefault, redirectTo) })
		}
	}
}

// maskFailureCase 는 실패 경우 하나를 돌린다. viaDefault 면 c.mask 를 기본 프로필로 두고 mask 없이 부른다.
func maskFailureCase(t *testing.T, c maskFailure, viaDefault bool, redirectTo *fakeMaskTarget) {
	var m *fakeMasker
	switch {
	case c.maskURL == "-":
		withMask(t, "")
	case c.maskURL != "":
		withMask(t, c.maskURL)
	default:
		m = newFakeMasker(t, c.reply)
		withMask(t, m.URL)
	}
	if c.timeout > 0 {
		maskTimeout = c.timeout
	}
	mask := c.mask
	if viaDefault {
		maskDefault, mask = c.mask, ""
	}
	hdr := http.Header{}
	if c.contentType != "" {
		hdr.Set("Content-Type", c.contentType)
	} else {
		hdr["Content-Type"] = nil // Go 서버가 내용을 보고 정하지 않게
	}
	target := newFakeMaskTarget(t, http.StatusOK, hdr, maskJSONBody)
	for _, binary := range []bool{false, true} {
		before := target.count()
		r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", WantsBinary: binary, Mask: mask}, "/")
		if got := r.errorMessage(t); got != c.message {
			t.Errorf("wantsBinary=%v: message = %q, want %q", binary, got, c.message)
		}
		if got := target.count() - before; got != c.targetCalls {
			t.Errorf("wantsBinary=%v: target called %d times, want %d", binary, got, c.targetCalls)
		}
		r.assertNoTargetBody(t, maskJSONBody)
		if c.targetCalls == 0 && m != nil && m.count() != 0 {
			t.Errorf("masking service called for a request rejected before the target")
		}
		a, _ := r.auditFields(t)
		if a["result"] != "mask_error" {
			t.Errorf("audit result = %v, want mask_error", a["result"])
		}
		for _, k := range []string{"masked_total", "mask_passthrough"} {
			if _, ok := a[k]; ok {
				t.Errorf("audit line has %s on failure: %s", k, r.audit)
			}
		}
		if viaDefault && (a["mask_profile"] != c.mask || a["mask_default"] != true) {
			t.Errorf("audit line must name the default profile it tried: %s", r.audit)
		}
		if s := siemFields(t, r.siem); s["result"] != "error" {
			t.Errorf("siem result = %q, want error", s["result"])
		}
	}
	if redirectTo.count() != 0 {
		t.Errorf("masking client followed a redirect")
	}
}

func TestMaskEmptyBody(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMask(t, m.URL)
	for _, c := range []struct {
		method        string
		status        int
		contentLength string
	}{{"GET", http.StatusNoContent, ""}, {"HEAD", http.StatusOK, "1234"}} {
		hdr := http.Header{"Content-Type": {"application/json"}, "X-Pii-Masked-Total": {"9"}}
		if c.contentLength != "" {
			hdr.Set("Content-Length", c.contentLength) // HEAD 는 GET 본문의 길이를 알린다
		}
		target := newFakeMaskTarget(t, c.status, hdr, "")
		r := maskCall(t, Request{Url: target.URL + "/x", Method: c.method, Mask: "log"}, "/")
		resp := r.response(t)
		if resp.Data != "" || resp.Status != c.status {
			t.Errorf("%s: data %q status %d", c.method, resp.Data, resp.Status)
		}
		if resp.Headers["x-pii-profile"] != "log" || resp.Headers["x-pii-masked-total"] != "0" || resp.Headers["x-pii-masked"] != "" {
			t.Errorf("%s: headers %v", c.method, resp.Headers)
		}
		if resp.Headers["content-length"] != c.contentLength {
			t.Errorf("%s: content-length = %q, want %q (body was not changed)", c.method, resp.Headers["content-length"], c.contentLength)
		}
		if a, _ := r.auditFields(t); a["mask_profile"] != "log" || a["masked_total"] != float64(0) || a["result"] != "ok" {
			t.Errorf("%s: audit line %s", c.method, r.audit)
		}
	}
	if m.count() != 0 {
		t.Errorf("masking service called %d times for empty bodies", m.count())
	}
}

func TestMaskReplacesTargetPIIHeaders(t *testing.T) {
	m := newFakeMasker(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("X-PII-Passthrough", "true")
		maskLikeService(w, r, body)
	})
	withMask(t, m.URL)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}, "X-Pii-Masked-Total": {"0"},
		"X-Pii-Profile": {"log"}, "X-Pii-Forged": {"yes"}, "X-Other": {"kept"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log"}, "/")
	h := r.response(t).Headers
	want := map[string]string{"x-pii-profile": "log", "x-pii-masked-total": "1", "x-pii-masked": "email=1", "x-pii-passthrough": "true"}
	for k, v := range h {
		if strings.HasPrefix(k, "x-pii-") && want[k] != v {
			t.Errorf("header %s = %q must come from the masking service", k, v)
		}
	}
	for k, v := range want {
		if h[k] != v {
			t.Errorf("header %s = %q, want %q", k, h[k], v)
		}
	}
	if h["x-other"] != "kept" {
		t.Errorf("other headers must be kept: %v", h)
	}
}

func TestMaskForwardsContentEncoding(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMask(t, m.URL)
	// 가리는 호출은 호출자의 Accept-Encoding 을 지우지만, 대상이 요청하지 않은 압축으로 보내면 Go 클라이언트는 풀지 않아
	// Content-Encoding 이 그대로 온다(TestMaskUnrequestedCompressionFails 에도 있다)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"deflate", "br"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log", Headers: map[string]string{"Accept-Encoding": "br"}}, "/")
	if got := r.errorMessage(t); got != "(Proxy Error) Masking failed: unsupported_content_encoding" {
		t.Errorf("message = %q", got)
	}
	if ce := m.last().contentEncoding; len(ce) != 2 || ce[0] != "deflate" || ce[1] != "br" {
		t.Errorf("Content-Encoding sent = %v, want [deflate br]", ce)
	}
	r.assertNoTargetBody(t, maskJSONBody)
}

func TestMaskAuditLine(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMask(t, m.URL)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	base := []string{"audit", "timestamp", "env", "user", "method", "url", "host", "status", "latency_ms", "bytes", "result"}

	plain := maskCall(t, Request{Url: target.URL + "/x", Method: "GET"}, "/")
	if _, keys := plain.auditFields(t); strings.Join(keys, ",") != strings.Join(base, ",") {
		t.Errorf("audit keys without mask = %v, want %v", keys, base)
	}

	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log"}, "/")
	a, keys := r.auditFields(t)
	if want := append(append([]string{}, base...), "mask_profile", "masked_total"); strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Errorf("audit keys = %v, want %v", keys, want)
	}
	for k, want := range map[string]interface{}{"audit": "hoppscotch", "user": "dev@example.com", "method": "GET", "host": "127.0.0.1",
		"status": float64(200), "bytes": float64(len(maskJSONBody)), "result": "ok", "mask_profile": "log", "masked_total": float64(1)} {
		if a[k] != want {
			t.Errorf("%s = %v, want %v", k, a[k], want)
		}
	}
	if s := siemFields(t, r.siem); s["result"] != "success" || s["action"] != "api.get" {
		t.Errorf("siem line = %v", s)
	}
	if strings.Contains(r.audit, maskReplacement) || strings.Contains(r.siem, maskReplacement) {
		t.Errorf("masked values must not be recorded: %s %s", r.audit, r.siem)
	}
	r.assertNoTargetBody(t, maskJSONBody)

	// 형식이 틀린 프로필은 기록하지 않는다(클라이언트가 보낸 임의의 문자열이다)
	bad := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "Bad Profile"}, "/")
	if a, _ := bad.auditFields(t); a["result"] != "mask_error" || a["mask_profile"] != nil {
		t.Errorf("invalid profile audit line = %s", bad.audit)
	}
	// 마스킹 서비스가 실패하면 요청한 프로필만 남고 건수는 없다
	withMask(t, "")
	off := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log"}, "/")
	if a, _ := off.auditFields(t); a["result"] != "mask_error" || a["mask_profile"] != "log" || a["masked_total"] != nil {
		t.Errorf("masking disabled audit line = %s", off.audit)
	}
}

// 마스킹 호출은 HTTP(S)_PROXY 를 타지 않는다. 시험의 가짜 서버는 127.0.0.1 이라 Go 가 원래 프록시를 쓰지 않고,
// http.ProxyFromEnvironment 는 처음 부를 때의 환경 변수를 계속 쓰므로, 끝에서 끝까지 부르는 시험으로는 이것을 가려낼 수 없다.
// 그래서 마스킹 클라이언트의 transport 가 프록시를 쓰지 않도록 만들어졌는지를 직접 본다.
func TestMaskClientBypassesProxy(t *testing.T) {
	tr, ok := maskClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("masking client must use its own *http.Transport, got %T", maskClient.Transport)
	}
	if tr.Proxy != nil {
		t.Error("masking transport must not use HTTP(S)_PROXY")
	}
	if tr == http.DefaultTransport {
		t.Error("masking client must not share the default transport (it uses HTTP(S)_PROXY)")
	}
}

func TestParseMaskEnv(t *testing.T) {
	if u, d, err := parseMaskEnv("", "not-a-duration"); err != nil || u != "" || d != 6*time.Second {
		t.Errorf("unset: %q %v %v", u, d, err)
	}
	if u, d, err := parseMaskEnv("https://masking.example.com/", ""); err != nil || u != "https://masking.example.com" || d != 6*time.Second {
		t.Errorf("default timeout: %q %v %v", u, d, err)
	}
	if u, d, err := parseMaskEnv("http://masking.example.svc:8080/base", "2500ms"); err != nil || u != "http://masking.example.svc:8080/base" || d != 2500*time.Millisecond {
		t.Errorf("custom: %q %v %v", u, d, err)
	}
	for _, c := range [][2]string{{"masking.example.com", ""}, {"ftp://masking.example.com", ""}, {"https://", ""},
		{"https://masking.example.com/?a=1", ""}, {"https://masking.example.com", "6"}, {"https://masking.example.com", "-1s"}} {
		if _, _, err := parseMaskEnv(c[0], c[1]); err == nil {
			t.Errorf("parseMaskEnv(%q, %q) must fail", c[0], c[1])
		}
	}
}

// assertNoKey 는 응답 · 기록 어디에도 호출자 키가 없는지 본다.
func (r maskResult) assertNoKey(t *testing.T) {
	t.Helper()
	for where, s := range map[string]string{"response": r.raw, "audit line": r.audit, "siem line": r.siem, "logs": r.logs} {
		if strings.Contains(s, maskTestKey) {
			t.Errorf("%s leaks the masking key: %s", where, s)
		}
	}
}

// 호출자 키는 마스킹 호출에만 실리고 대상 API 로는 가지 않는다. 호출자가 대상에 보내는 Authorization 은 그대로 간다.
func TestMaskKeyOnlyOnMaskingCall(t *testing.T) {
	m := newFakeMasker(t, maskLikeServiceWithKey(maskTestKey))
	withMask(t, m.URL)
	maskToken = maskTestKey
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	for _, c := range []struct {
		name       string
		headers    map[string]string
		targetAuth []string
	}{
		{"caller sends no Authorization", nil, nil},
		{"caller sends its own Authorization", map[string]string{"Authorization": "Bearer caller-own-fictional"}, []string{"Bearer caller-own-fictional"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, path := range []string{"/", "/cli"} {
				if path == "/cli" {
					now := time.Now()
					withPAT(t, &fakePATs{owners: map[string]*patOwner{strings.TrimPrefix(testPATGood, "pat-"): goodOwner(now, 30)}}, now)
				}
				r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log", Headers: c.headers, AccessToken: testPATGood}, path)
				if resp := r.response(t); resp.Data != strings.ReplaceAll(maskJSONBody, maskMarker, maskReplacement) {
					t.Errorf("%s: data = %q", path, resp.Data)
				}
				if got := m.last().authorization; len(got) != 1 || got[0] != "Bearer "+maskTestKey {
					t.Errorf("%s: masking call Authorization = %q", path, got)
				}
				if got := target.lastAuth(); strings.Join(got, "|") != strings.Join(c.targetAuth, "|") {
					t.Errorf("%s: target Authorization = %q, want %q", path, got, c.targetAuth)
				}
				r.assertNoKey(t)
			}
		})
	}
}

// 키를 설정하지 않으면 Authorization 헤더를 보내지 않는다. 인증을 켠 마스킹 서비스는 401 을 주고, 원문은 나가지 않는다.
func TestMaskWithoutKeySendsNoHeader(t *testing.T) {
	m := newFakeMasker(t, maskLikeServiceWithKey(maskTestKey))
	withMask(t, m.URL)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log"}, "/")
	if got := m.last().authorization; len(got) != 0 {
		t.Errorf("masking call without a key sent Authorization %q", got)
	}
	if got := r.errorMessage(t); got != "(Proxy Error) Masking failed: unauthorized (401)" {
		t.Errorf("message = %q", got)
	}
	if !strings.Contains(r.logs, "PROXYSCOTCH_MASK_TOKEN_FILE is not set") {
		t.Errorf("the log should say that no key is configured: %s", r.logs)
	}
	r.assertNoTargetBody(t, maskJSONBody)
}

// 틀린 키로 401 을 받으면 원문 대신 401 이라는 것만 알리고, 키는 응답 · 기록 어디에도 남기지 않는다.
func TestMaskWrongKey401(t *testing.T) {
	m := newFakeMasker(t, maskLikeServiceWithKey("fake-other-key-Qp3"))
	withMask(t, m.URL)
	maskToken = maskTestKey
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	for _, binary := range []bool{false, true} {
		r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Mask: "log", WantsBinary: binary}, "/")
		if got := r.errorMessage(t); got != "(Proxy Error) Masking failed: unauthorized (401)" {
			t.Errorf("wantsBinary=%v: message = %q", binary, got)
		}
		if a, _ := r.auditFields(t); a["result"] != "mask_error" {
			t.Errorf("wantsBinary=%v: audit result = %v", binary, a["result"])
		}
		if strings.Contains(r.logs, "PROXYSCOTCH_MASK_TOKEN_FILE is not set") {
			t.Errorf("a key was configured: %s", r.logs)
		}
		r.assertNoTargetBody(t, maskJSONBody)
		r.assertNoKey(t)
	}
}

func TestReadMaskToken(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for content, want := range map[string]string{maskTestKey: maskTestKey, "  " + maskTestKey + " \r\n\n": maskTestKey, "\t" + maskTestKey + "\n": maskTestKey} {
		if got, err := readMaskToken(write("key", content)); err != nil || got != want {
			t.Errorf("readMaskToken(%q) = %q, %v", content, got, err)
		}
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "missing"), "empty": write("empty", ""),
		"only whitespace": write("blank", " \n\t\r\n"), "directory": dir} {
		if _, err := readMaskToken(path); err == nil || !strings.Contains(err.Error(), "PROXYSCOTCH_MASK_TOKEN_FILE") {
			t.Errorf("%s: want an error naming PROXYSCOTCH_MASK_TOKEN_FILE, got %v", name, err)
		}
	}
}

// PROXYSCOTCH_MASK_TOKEN_FILE 을 설정했는데 읽을 수 없거나 비었으면 시작하지 않는다. initMaskFromEnv 는 log.Fatal 로 멈추므로
// 테스트 바이너리를 자식 프로세스로 다시 띄워 종료 코드를 본다.
func TestMaskTokenFileRefusesStart(t *testing.T) {
	if os.Getenv("PROXYSCOTCH_MASK_INIT_CHILD") == "1" {
		initMaskFromEnv()
		os.Stdout.WriteString("STARTED\n")
		return
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	blank := filepath.Join(dir, "blank")
	good := filepath.Join(dir, "good")
	for p, content := range map[string]string{empty: "", blank: "\n  \n", good: maskTestKey + "\n"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, url, file string
		start           bool
	}{
		{"missing file", "https://masking.example.com", filepath.Join(dir, "missing"), false},
		{"empty file", "https://masking.example.com", empty, false},
		{"only whitespace", "https://masking.example.com", blank, false},
		{"missing file, masking off", "", filepath.Join(dir, "missing"), false},
		{"readable key", "https://masking.example.com", good, true},
		{"not set", "https://masking.example.com", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestMaskTokenFileRefusesStart$", "-test.count=1")
			cmd.Dir = dir // 자식이 만드는 logs 폴더를 임시 폴더에 둔다
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "PROXYSCOTCH_MASK_") {
					cmd.Env = append(cmd.Env, e)
				}
			}
			cmd.Env = append(cmd.Env, "PROXYSCOTCH_MASK_INIT_CHILD=1", "PROXYSCOTCH_MASK_URL="+c.url)
			if c.file != "" {
				cmd.Env = append(cmd.Env, "PROXYSCOTCH_MASK_TOKEN_FILE="+c.file)
			}
			out, err := cmd.CombinedOutput()
			started := err == nil && strings.Contains(string(out), "STARTED")
			if started != c.start {
				t.Errorf("started = %v, want %v (err %v): %s", started, c.start, err, out)
			}
			if !c.start && !strings.Contains(string(out), "PROXYSCOTCH_MASK_TOKEN_FILE") {
				t.Errorf("the refusal should name PROXYSCOTCH_MASK_TOKEN_FILE: %s", out)
			}
			if strings.Contains(string(out), maskTestKey) {
				t.Errorf("startup output leaks the key: %s", out)
			}
		})
	}
}

// withMaskMode 는 가리는 호출 하나를 준비하고 요청에 넣을 mask 를 돌려준다. viaDefault 면 기본 프로필 log 로 두고 mask 를 비운다.
func withMaskMode(t *testing.T, base string, viaDefault bool) string {
	t.Helper()
	if viaDefault {
		withMaskDefault(t, base, "log")
		return ""
	}
	withMask(t, base)
	return "log"
}

func maskModeName(viaDefault bool) string {
	if viaDefault {
		return "PROXYSCOTCH_MASK_DEFAULT"
	}
	return "requested mask"
}

// 가리는 호출은 Range · If-Range 를 대상에 보내지 않는다. 본문을 4바이트씩 나눠 달라고 해도 매번 가린 본문 전체가 오고,
// 이어 붙여도 원문 값이 나오지 않는다. 기본 프로필과 요청한 mask, 웹 경로와 /cli 를 모두 본다.
func TestMaskRangeCannotSplitTheBody(t *testing.T) {
	var mu sync.Mutex
	var rangeSeen []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		for _, k := range []string{"Range", "If-Range"} { // 제품 코드의 목록을 쓰지 않는다 - 목록이 빠지면 시험도 같이 빠진다
			if v := r.Header.Values(k); len(v) > 0 {
				rangeSeen = append(rangeSeen, k+": "+strings.Join(v, ","))
			}
		}
		mu.Unlock()
		switch r.URL.Path {
		case "/export.csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader(maskRangeCSV))
		case "/user.json":
			w.Header().Set("Content-Type", "application/json")
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader(maskJSONBody))
		}
	}))
	t.Cleanup(target.Close)
	withGoodPAT(t)
	keys := []string{"Range", "range", "RANGE"} // 요청 JSON 의 헤더 이름은 호출자가 마음대로 쓴다
	for _, viaDefault := range []bool{false, true} {
		for _, path := range []string{"/", "/cli"} {
			for _, c := range []struct{ file, full string }{{"/export.csv", maskRangeCSV}, {"/user.json", maskJSONBody}} {
				name := fmt.Sprintf("%s %s %s", maskModeName(viaDefault), path, c.file)
				m := newFakeMasker(t, maskLikeService)
				mask := withMaskMode(t, m.URL, viaDefault)
				want := strings.ReplaceAll(c.full, maskMarker, maskReplacement)
				var joined strings.Builder
				calls := 0
				for off := 0; off < len(c.full); off += 4 {
					hdr := map[string]string{keys[calls%len(keys)]: fmt.Sprintf("bytes=%d-%d", off, off+3), "if-range": `"fictional-etag"`}
					calls++
					r := maskCall(t, Request{Method: "GET", Url: target.URL + c.file, Mask: mask, AccessToken: testPATGood, Headers: hdr}, path)
					resp := r.response(t)
					if resp.Status != http.StatusOK || resp.Data != want || resp.Headers["content-range"] != "" {
						t.Fatalf("%s: range %d-%d: status %d, data %q, headers %v; want the whole masked body", name, off, off+3, resp.Status, resp.Data, resp.Headers)
					}
					joined.WriteString(resp.Data)
					r.assertNoTargetBody(t, c.full)
				}
				if strings.Contains(joined.String(), maskMarker) {
					t.Errorf("%s: %d range responses put together contain the unmasked value", name, calls)
				}
				if m.count() != calls {
					t.Errorf("%s: masking service called %d times for %d calls", name, m.count(), calls)
				}
			}
		}
	}
	if len(rangeSeen) != 0 {
		t.Errorf("target received range headers %d times on masked calls, first %s", len(rangeSeen), rangeSeen[0])
	}
}

// 대상이 Range 없이도 일부만 보내면(206 또는 Content-Range) 가리는 호출은 마스킹 서비스를 부르지 않고 닫힌 실패로 끝난다.
func TestMaskPartialResponseFails(t *testing.T) {
	withGoodPAT(t)
	for _, c := range []struct {
		name   string
		status int
		hdr    http.Header
	}{
		{"206", http.StatusPartialContent, http.Header{"Content-Type": {"application/json"}}},
		{"206 with Content-Range", http.StatusPartialContent, http.Header{"Content-Type": {"text/csv"}, "Content-Range": {"bytes 0-3/86"}}},
		{"200 with Content-Range", http.StatusOK, http.Header{"Content-Type": {"application/json"}, "Content-Range": {"bytes 0-67/68"}}},
	} {
		target := newFakeMaskTarget(t, c.status, c.hdr, maskJSONBody)
		for _, viaDefault := range []bool{false, true} {
			for _, path := range []string{"/", "/cli"} {
				for _, binary := range []bool{false, true} {
					name := fmt.Sprintf("%s %s %s wantsBinary=%v", c.name, maskModeName(viaDefault), path, binary)
					m := newFakeMasker(t, maskLikeService)
					mask := withMaskMode(t, m.URL, viaDefault)
					r := maskCall(t, Request{Method: "GET", Url: target.URL + "/x", Mask: mask, AccessToken: testPATGood, WantsBinary: binary}, path)
					if got := r.errorMessage(t); got != "(Proxy Error) Masking failed: partial_content" {
						t.Errorf("%s: message = %q", name, got)
					}
					if m.count() != 0 {
						t.Errorf("%s: masking service called for a partial body", name)
					}
					r.assertNoTargetBody(t, maskJSONBody)
					a, _ := r.auditFields(t)
					if a["result"] != "mask_error" || a["status"] != float64(c.status) || a["mask_profile"] != "log" || a["masked_total"] != nil {
						t.Errorf("%s: audit line %s", name, r.audit)
					}
				}
			}
		}
	}
}

// 가리는 호출의 statusText 는 대상이 보낸 사유 문구가 아니라 상태 코드의 표준 문구다(모르는 코드면 빈 문자열).
// 가리지 않는 호출은 r9 대로 대상의 문구를 그대로 준다(TestMaskDefaultUnsetMatchesR9 에도 있다).
func TestMaskStatusTextIsStandard(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			writeRawStatus(w, "200 Fictional "+maskMarker, "application/json", maskJSONBody)
		case "/missing":
			writeRawStatus(w, "404 Fictional "+maskMarker, "application/json", maskJSONBody)
		case "/custom":
			writeRawStatus(w, "299 Fictional "+maskMarker, "application/json", maskJSONBody)
		}
	}))
	t.Cleanup(target.Close)
	withGoodPAT(t)
	want := strings.ReplaceAll(maskJSONBody, maskMarker, maskReplacement)
	for _, viaDefault := range []bool{false, true} {
		for _, path := range []string{"/", "/cli"} {
			for _, c := range []struct {
				file, statusText string
				status           int
			}{{"/ok", "OK", 200}, {"/missing", "Not Found", 404}, {"/custom", "", 299}} {
				name := fmt.Sprintf("%s %s %s", maskModeName(viaDefault), path, c.file)
				m := newFakeMasker(t, maskLikeService)
				mask := withMaskMode(t, m.URL, viaDefault)
				r := maskCall(t, Request{Method: "GET", Url: target.URL + c.file, Mask: mask, AccessToken: testPATGood}, path)
				resp := r.response(t)
				if resp.Status != c.status || resp.StatusText != c.statusText || resp.Data != want {
					t.Errorf("%s: status %d statusText %q data %q, want %d %q", name, resp.Status, resp.StatusText, resp.Data, c.status, c.statusText)
				}
				r.assertNoTargetBody(t, maskJSONBody)
			}
		}
	}
	// 가리지 않는 호출(기본 프로필 없음, mask 없음)은 지금처럼 대상의 문구를 그대로 준다
	withMask(t, "")
	if resp := maskCall(t, Request{Method: "GET", Url: target.URL + "/ok"}, "/").response(t); resp.StatusText != "Fictional "+maskMarker {
		t.Errorf("unmasked statusText = %q, want the target's reason phrase", resp.StatusText)
	}
}
