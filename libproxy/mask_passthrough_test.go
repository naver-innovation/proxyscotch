package libproxy

// [wasl] 마스킹 서비스가 원문을 통과시킨 호출의 Audit 표시(mask_passthrough)와, 가리는 호출에서 Accept-Encoding 을 지우는 것을 본다.
// 대상 API 와 마스킹 서비스는 httptest 가짜이고, 시험 데이터는 모두 지어낸 값이다.

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// maskPNGBody 는 지어낸 이진 본문이다. 마스킹 서비스가 지원하지 않는 형식이라 원문 그대로 통과한다.
const maskPNGBody = "\x89PNG\r\n\x1a\nfictional image bytes"

// maskReplyPassthrough 는 받은 본문을 그대로 돌려주고 X-PII-Passthrough 에 values 를 그대로 다는 마스킹 서비스다.
func maskReplyPassthrough(values ...string) func(w http.ResponseWriter, r *http.Request, body []byte) {
	return func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.Header().Set("X-PII-Profile", r.URL.Query().Get("profile"))
		w.Header().Set("X-PII-Masked-Total", "0")
		w.Header()["X-Pii-Passthrough"] = values
		_, _ = w.Write(body)
	}
}

// maskLikeServicePassthrough 는 지원하지 않는 형식을 원문 그대로 통과시키도록 설정한 마스킹 서비스다.
// JSON · 글은 maskLikeService 처럼 가리고, 압축된 본문(Content-Encoding)은 지금처럼 415 로 거절한다.
func maskLikeServicePassthrough(w http.ResponseWriter, r *http.Request, body []byte) {
	mediaType := strings.TrimSpace(strings.Split(strings.ToLower(r.Header.Get("Content-Type")), ";")[0])
	supported := mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") || strings.HasPrefix(mediaType, "text/")
	if supported || len(r.Header.Values("Content-Encoding")) > 0 || r.Method != http.MethodPost || r.URL.Path != "/v1/mask" {
		maskLikeService(w, r, body)
		return
	}
	maskReplyPassthrough("true")(w, r, body)
}

// 마스킹 서비스가 원문을 통과시키면(X-PII-Passthrough: true, X-PII-Masked-Total: 0) 원문을 그대로 돌려주고,
// Audit 줄 끝에 mask_passthrough: true 를 더한다. SIEM 줄은 계약 형식 그대로다.
func TestMaskPassthroughAudit(t *testing.T) {
	withGoodPAT(t)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"image/png"}}, maskPNGBody)
	for _, viaDefault := range []bool{false, true} {
		for _, path := range []string{"/", "/cli"} {
			for _, binary := range []bool{false, true} {
				name := fmt.Sprintf("%s %s wantsBinary=%v", maskModeName(viaDefault), path, binary)
				m := newFakeMasker(t, maskLikeServicePassthrough)
				mask := withMaskMode(t, m.URL, viaDefault)
				r := maskCall(t, Request{Method: "GET", Url: target.URL + "/logo.png", Mask: mask, AccessToken: testPATGood, WantsBinary: binary}, path)
				resp := r.response(t)
				if binary && decodeBinary(t, resp) != maskPNGBody {
					t.Errorf("%s: data = %q, want the original body", name, decodeBinary(t, resp))
				}
				for k, v := range map[string]string{"x-pii-profile": "log", "x-pii-masked-total": "0", "x-pii-passthrough": "true"} {
					if resp.Headers[k] != v {
						t.Errorf("%s: header %s = %q, want %q", name, k, resp.Headers[k], v)
					}
				}
				if m.count() != 1 || m.last().body != maskPNGBody {
					t.Errorf("%s: masking service calls %d, last %+v", name, m.count(), m.last())
				}
				a, keys := r.auditFields(t)
				if a["result"] != "ok" || a["mask_profile"] != "log" || a["masked_total"] != float64(0) || a["mask_passthrough"] != true {
					t.Errorf("%s: audit line %s", name, r.audit)
				}
				// /cli 줄에는 user_id 가 더 있으므로 result 뒤만 본다
				want := []string{"mask_profile", "masked_total"}
				if viaDefault {
					want = append(want, "mask_default")
				}
				want = append(want, "mask_passthrough")
				if len(keys) < len(want)+1 || keys[len(keys)-len(want)-1] != "result" || strings.Join(keys[len(keys)-len(want):], ",") != strings.Join(want, ",") {
					t.Errorf("%s: audit keys = %v, want %v after result (mask_passthrough after the existing fields)", name, keys, want)
				}
				if s := siemFields(t, r.siem); s["result"] != "success" { // siemFields 는 계약 밖의 키가 있으면 실패한다
					t.Errorf("%s: siem line %s", name, r.siem)
				}
			}
		}
	}
}

// 가렸는데 0건인 호출은 masked_total: 0 만 남고 mask_passthrough 는 없다. 마스킹 서비스가 X-PII-Passthrough: false 를 보내도 같다.
func TestMaskZeroMaskedHasNoPassthroughMark(t *testing.T) {
	const noPII = `{"user":{"id":7},"note":"fictional"}`
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, noPII)
	for _, viaDefault := range []bool{false, true} {
		for _, c := range []struct {
			name        string
			reply       func(w http.ResponseWriter, r *http.Request, body []byte)
			passthrough string // 호출자에게 넘어가는 x-pii-passthrough
		}{
			{"no passthrough header", maskLikeService, ""},
			{"passthrough false", maskReplyPassthrough("false"), "false"},
		} {
			name := maskModeName(viaDefault) + " " + c.name
			m := newFakeMasker(t, c.reply)
			mask := withMaskMode(t, m.URL, viaDefault)
			r := maskCall(t, Request{Method: "GET", Url: target.URL + "/x", Mask: mask}, "/")
			resp := r.response(t)
			if resp.Data != noPII || resp.Headers["x-pii-masked-total"] != "0" || resp.Headers["x-pii-passthrough"] != c.passthrough {
				t.Errorf("%s: data %q headers %v", name, resp.Data, resp.Headers)
			}
			a, _ := r.auditFields(t)
			if a["result"] != "ok" || a["masked_total"] != float64(0) {
				t.Errorf("%s: audit line %s", name, r.audit)
			}
			if _, ok := a["mask_passthrough"]; ok {
				t.Errorf("%s: a call masked with 0 matches must not be marked as passed through: %s", name, r.audit)
			}
		}
	}
}

// gzipString 은 s 를 gzip 으로 압축한다.
func gzipString(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := io.WriteString(zw, s); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// fakeEncodingTarget 은 Accept-Encoding 을 보고 답하는 대상 API 다. 요청마다 받은 Accept-Encoding 값을 남긴다.
//   - /user.json: 요청의 Accept-Encoding 에 gzip 이 있으면 gzip 으로 압축하고 Content-Encoding: gzip 과 압축된 길이를 단다. 없으면 그대로 보낸다.
//   - /br, /deflate, /br-gzip: 요청과 관계없이 그 Content-Encoding 을 단다(요청하지 않은 압축).
//   - /not-gzip: Content-Encoding: gzip 을 달지만 본문은 압축하지 않았다.
type fakeEncodingTarget struct {
	*httptest.Server
	mu   sync.Mutex
	seen [][]string
}

func newFakeEncodingTarget(t *testing.T) *fakeEncodingTarget {
	t.Helper()
	compressed := gzipString(t, maskJSONBody)
	f := &fakeEncodingTarget{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r.Header.Values("Accept-Encoding"))
		f.mu.Unlock()
		w.Header()["Date"] = nil
		w.Header().Set("Content-Type", "application/json")
		body := []byte(maskJSONBody)
		switch r.URL.Path {
		case "/user.json":
			if strings.Contains(strings.Join(r.Header.Values("Accept-Encoding"), ","), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				body = compressed
			}
		case "/br":
			w.Header().Set("Content-Encoding", "br")
		case "/deflate":
			w.Header().Set("Content-Encoding", "deflate")
		case "/br-gzip":
			w.Header()["Content-Encoding"] = []string{"br", "gzip"}
		case "/not-gzip":
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	t.Cleanup(f.Close)
	return f
}

// last 는 마지막 요청이 받은 Accept-Encoding 값이다.
func (f *fakeEncodingTarget) last() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seen) == 0 {
		return nil
	}
	return f.seen[len(f.seen)-1]
}

// 가리는 호출은 호출자의 Accept-Encoding 을 대상에 보내지 않는다. Go 클라이언트가 gzip 을 직접 요청하고 풀어 주므로,
// 호출자가 gzip 을 요청해도 오류 대신 가린 본문을 받는다. 헤더 이름은 호출자가 마음대로 쓰므로 대소문자 변형도 본다.
func TestMaskStripsAcceptEncoding(t *testing.T) {
	withGoodPAT(t)
	target := newFakeEncodingTarget(t)
	want := strings.ReplaceAll(maskJSONBody, maskMarker, maskReplacement)
	callerHeaders := []map[string]string{
		{"Accept-Encoding": "gzip"},
		{"accept-encoding": "gzip, deflate, br"},
		{"ACCEPT-ENCODING": "br"},
		{"Accept-Encoding": "identity"},
	}
	for _, viaDefault := range []bool{false, true} {
		for _, path := range []string{"/", "/cli"} {
			for _, hdr := range callerHeaders {
				for _, binary := range []bool{false, true} {
					name := fmt.Sprintf("%s %s %v wantsBinary=%v", maskModeName(viaDefault), path, hdr, binary)
					m := newFakeMasker(t, maskLikeService)
					mask := withMaskMode(t, m.URL, viaDefault)
					r := maskCall(t, Request{Method: "GET", Url: target.URL + "/user.json", Mask: mask, AccessToken: testPATGood, Headers: hdr, WantsBinary: binary}, path)
					if got := target.last(); len(got) != 1 || got[0] != "gzip" {
						t.Errorf("%s: target received Accept-Encoding %q, want only the gzip the Go client asks for", name, got)
					}
					resp := r.response(t)
					got := resp.Data
					if binary {
						got = decodeBinary(t, resp)
					}
					if got != want {
						t.Errorf("%s: data = %q, want %q", name, got, want)
					}
					// Go 클라이언트가 gzip 을 풀면서 Content-Encoding 과 Content-Length 를 지운다
					if _, ok := resp.Headers["content-encoding"]; ok {
						t.Errorf("%s: content-encoding must be gone after the Go client decompressed: %v", name, resp.Headers)
					}
					if _, ok := resp.Headers["content-length"]; ok {
						t.Errorf("%s: content-length must be gone after the Go client decompressed: %v", name, resp.Headers)
					}
					if resp.Headers["x-pii-profile"] != "log" || resp.Headers["x-pii-masked-total"] != "1" {
						t.Errorf("%s: headers %v", name, resp.Headers)
					}
					seen := m.last()
					if len(seen.contentEncoding) != 0 || seen.body != maskJSONBody {
						t.Errorf("%s: masking service must get the decompressed body without Content-Encoding, got %v %q", name, seen.contentEncoding, seen.body)
					}
					a, _ := r.auditFields(t)
					if a["result"] != "ok" || a["masked_total"] != float64(1) || a["bytes"] != float64(len(maskJSONBody)) {
						t.Errorf("%s: audit line %s", name, r.audit)
					}
					r.assertNoTargetBody(t, maskJSONBody)
				}
			}
		}
	}
}

// 대상이 요청하지 않은 압축으로 보내면 Go 클라이언트가 풀지 않으므로, 지금처럼 마스킹 서비스가 거절하고 원문은 나가지 않는다.
// Content-Encoding: gzip 이라면서 압축하지 않은 본문은 Go 클라이언트가 풀다 실패하므로 마스킹 서비스를 부르기 전에 오류로 끝난다.
func TestMaskUnrequestedCompressionFails(t *testing.T) {
	withGoodPAT(t)
	target := newFakeEncodingTarget(t)
	for _, viaDefault := range []bool{false, true} {
		for _, path := range []string{"/", "/cli"} {
			for _, c := range []struct {
				file     string
				message  string
				encoding []string // 마스킹 서비스가 받는 Content-Encoding. nil 이면 마스킹 서비스를 부르지 않는다
				result   string
			}{
				{"/br", "(Proxy Error) Masking failed: unsupported_content_encoding", []string{"br"}, "mask_error"},
				{"/deflate", "(Proxy Error) Masking failed: unsupported_content_encoding", []string{"deflate"}, "mask_error"},
				{"/br-gzip", "(Proxy Error) Masking failed: unsupported_content_encoding", []string{"br", "gzip"}, "mask_error"},
				{"/not-gzip", "(Proxy Error) Request failed.", nil, "response_error"},
			} {
				for _, binary := range []bool{false, true} {
					name := fmt.Sprintf("%s %s %s wantsBinary=%v", maskModeName(viaDefault), path, c.file, binary)
					m := newFakeMasker(t, maskLikeServicePassthrough)
					mask := withMaskMode(t, m.URL, viaDefault)
					r := maskCall(t, Request{Method: "GET", Url: target.URL + c.file, Mask: mask, AccessToken: testPATGood,
						Headers: map[string]string{"Accept-Encoding": "gzip"}, WantsBinary: binary}, path)
					if got := r.errorMessage(t); got != c.message {
						t.Errorf("%s: message = %q, want %q", name, got, c.message)
					}
					if got := target.last(); len(got) != 1 || got[0] != "gzip" {
						t.Errorf("%s: target received Accept-Encoding %q", name, got)
					}
					switch {
					case c.encoding == nil && m.count() != 0:
						t.Errorf("%s: masking service called %d times", name, m.count())
					case c.encoding != nil && strings.Join(m.last().contentEncoding, ",") != strings.Join(c.encoding, ","):
						t.Errorf("%s: masking service got Content-Encoding %v, want %v", name, m.last().contentEncoding, c.encoding)
					}
					a, _ := r.auditFields(t)
					if a["result"] != c.result || a["mask_profile"] != "log" {
						t.Errorf("%s: audit line %s", name, r.audit)
					}
					for _, k := range []string{"masked_total", "mask_passthrough"} {
						if _, ok := a[k]; ok {
							t.Errorf("%s: audit line has %s on failure: %s", name, k, r.audit)
						}
					}
					r.assertNoTargetBody(t, maskJSONBody)
				}
			}
		}
	}
}

// 가리지 않는 호출(마스킹이 꺼진 배포, 또는 기본 프로필 없이 mask 를 넣지 않은 호출)은 호출자의 Accept-Encoding 을 그대로 보내고,
// 지금처럼 Go 클라이언트가 풀지 않은 압축 본문과 대상의 Content-Encoding · Content-Length 를 그대로 돌려준다.
func TestMaskOffKeepsAcceptEncoding(t *testing.T) {
	withGoodPAT(t)
	target := newFakeEncodingTarget(t)
	compressed := string(gzipString(t, maskJSONBody))
	m := newFakeMasker(t, maskLikeService)
	for _, base := range []string{"", m.URL} {
		withMask(t, base)
		for _, path := range []string{"/", "/cli"} {
			for _, c := range []struct {
				name     string
				headers  map[string]string
				targetAE []string // 대상이 받는 Accept-Encoding
				data     string   // 호출자가 받는 본문
				encoding string   // 호출자가 받는 content-encoding
			}{
				{"gzip", map[string]string{"Accept-Encoding": "gzip"}, []string{"gzip"}, compressed, "gzip"},
				{"lower-case name with q-values", map[string]string{"accept-encoding": "br;q=1.0, gzip;q=0.5"}, []string{"br;q=1.0, gzip;q=0.5"}, compressed, "gzip"},
				{"identity", map[string]string{"Accept-Encoding": "identity"}, []string{"identity"}, maskJSONBody, ""},
				// 호출자가 정하지 않으면 지금처럼 Go 클라이언트가 gzip 을 요청하고 풀어 준다
				{"not set", nil, []string{"gzip"}, maskJSONBody, ""},
			} {
				name := fmt.Sprintf("mask URL %q %s %s", base, path, c.name)
				r := maskCall(t, Request{Method: "GET", Url: target.URL + "/user.json", AccessToken: testPATGood, Headers: c.headers, WantsBinary: true}, path)
				if got := target.last(); strings.Join(got, "|") != strings.Join(c.targetAE, "|") {
					t.Errorf("%s: target received Accept-Encoding %q, want %q", name, got, c.targetAE)
				}
				resp := r.response(t)
				if got := decodeBinary(t, resp); got != c.data {
					t.Errorf("%s: data = %q, want %q", name, got, c.data)
				}
				if resp.Headers["content-encoding"] != c.encoding {
					t.Errorf("%s: content-encoding = %q, want %q", name, resp.Headers["content-encoding"], c.encoding)
				}
				if c.encoding != "" && resp.Headers["content-length"] != strconv.Itoa(len(c.data)) {
					t.Errorf("%s: content-length = %q, want the compressed length %d", name, resp.Headers["content-length"], len(c.data))
				}
				if a, _ := r.auditFields(t); a["result"] != "ok" || a["mask_profile"] != nil || a["mask_passthrough"] != nil {
					t.Errorf("%s: audit line %s", name, r.audit)
				}
			}
		}
	}
	if m.count() != 0 {
		t.Errorf("masking service called %d times for unmasked calls", m.count())
	}
}

// 가리는 호출이 기대는 Go 클라이언트의 자동 gzip 풀기가 켜져 있는지 본다. 프록시는 대상 호출에 http.DefaultTransport 를 쓴다.
func TestMaskTargetTransportDecompresses(t *testing.T) {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport is %T", http.DefaultTransport)
	}
	if tr.DisableCompression {
		t.Error("http.DefaultTransport must not disable compression: masked calls rely on the Go client asking for gzip and decompressing it")
	}
}
