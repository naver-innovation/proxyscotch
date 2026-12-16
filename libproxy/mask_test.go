package libproxy

// [wasl] 응답 본문 마스킹 검증. 대상 API 와 마스킹 서비스는 httptest 가짜를 쓴다. 본문의 표식(maskMarker)은 지어낸 값이다.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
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
)

// fakeMaskTarget 은 정해 둔 응답을 돌려주는 대상 API 다.
type fakeMaskTarget struct {
	*httptest.Server
	calls int32
}

func newFakeMaskTarget(t *testing.T, status int, hdr http.Header, body string) *fakeMaskTarget {
	t.Helper()
	f := &fakeMaskTarget{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.calls, 1)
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

// maskSeen 은 가짜 마스킹 서비스가 받은 요청이다.
type maskSeen struct {
	method, path, profile, contentType string
	contentEncoding                    []string
	body                               string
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
			r.Header.Values("Content-Encoding"), string(body)}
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

// withMask 는 마스킹 주소를 붙이고 테스트가 끝나면 되돌린다. 빈 문자열이면 마스킹이 꺼진 배포다.
func withMask(t *testing.T, base string) {
	t.Helper()
	t.Setenv("PROXYSCOTCH_ALLOW_LOOPBACK_TARGETS", "true") // 가짜 대상이 127.0.0.1 이다
	oldURL, oldTimeout := maskURL, maskTimeout
	maskURL, maskTimeout = base, 6*time.Second
	t.Cleanup(func() { maskURL, maskTimeout = oldURL, oldTimeout })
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
	var auditBuf, siemBuf, logBuf bytes.Buffer
	oa, osi, oi, oe, od := auditOut, siemOut, InfoLogger, ErrorLogger, DebugLogger
	auditOut, siemOut = log.New(&auditBuf, "", 0), log.New(&siemBuf, "", 0)
	InfoLogger, ErrorLogger, DebugLogger = log.New(&logBuf, "INFO: ", 0), log.New(&logBuf, "ERROR: ", 0), log.New(&logBuf, "DEBUG: ", 0)
	defer func() { auditOut, siemOut, InfoLogger, ErrorLogger, DebugLogger = oa, osi, oi, oe, od }()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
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

func TestMaskFailuresNeverReturnTheBody(t *testing.T) {
	redirectTo := newFakeMaskTarget(t, http.StatusOK, nil, "redirected")
	cases := []struct {
		name        string
		contentType string
		mask        string
		reply       func(w http.ResponseWriter, r *http.Request, body []byte) // 가짜 마스킹 서비스의 응답
		maskURL     string                                                    // 비어 있으면 가짜 서비스 주소, "-" 이면 마스킹이 꺼진 배포
		timeout     time.Duration
		message     string
		targetCalls int
	}{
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
		{name: "redirect is not followed", contentType: "application/json", mask: "log",
			reply: func(w http.ResponseWriter, r *http.Request, body []byte) {
				http.Redirect(w, r, redirectTo.URL+"/elsewhere", http.StatusTemporaryRedirect)
			}, message: "(Proxy Error) Masking failed.", targetCalls: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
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
			hdr := http.Header{}
			if c.contentType != "" {
				hdr.Set("Content-Type", c.contentType)
			} else {
				hdr["Content-Type"] = nil // Go 서버가 내용을 보고 정하지 않게
			}
			target := newFakeMaskTarget(t, http.StatusOK, hdr, maskJSONBody)
			for _, binary := range []bool{false, true} {
				before := target.count()
				r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", WantsBinary: binary, Mask: c.mask}, "/")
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
				if _, ok := a["masked_total"]; ok {
					t.Errorf("audit line has masked_total on failure: %s", r.audit)
				}
				if s := siemFields(t, r.siem); s["result"] != "error" {
					t.Errorf("siem result = %q, want error", s["result"])
				}
			}
			if redirectTo.count() != 0 {
				t.Errorf("masking client followed a redirect")
			}
		})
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
	// 호출자가 Accept-Encoding 을 정하면 Go 클라이언트가 풀지 않아 Content-Encoding 이 그대로 온다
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
