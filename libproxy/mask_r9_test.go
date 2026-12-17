package libproxy

// [wasl] PROXYSCOTCH_MASK_DEFAULT 를 설정하지 않은 배포가 r9(태그 master-215c664-r9)와 바이트 단위로 같은지 본다.
//
// maskR9Transcript 는 r9 에도 있는 시험 도구(maskCallRaw · newFakeMasker · withMask · withPAT)만 쓴다. testdata/mask_r9_transcript.txt 는
// r9 코드에 이 파일을 그대로 넣고 maskR9Transcript 를 돌려 뽑은 결과다. 지금 코드로 다시 뽑아 덮어쓰지 않는다 - 그러면 비교할 기준이 없어진다.
// 시험 데이터는 모두 지어낸 값이다.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	maskR9Timestamp = regexp.MustCompile(`"(timestamp|time)":"[^"]*"`)
	maskR9Latency   = regexp.MustCompile(`"latency_ms":[0-9]+`)
)

// maskR9Transcript 는 마스킹 서비스가 켜진 배포와 꺼진 배포에 여러 요청 JSON 을 보내고, 호출마다 다음을 이어 붙인다.
// 보낸 요청 JSON, 프록시 응답 원문, 대상 API 가 받은 요청(method · 경로 · 헤더 전부 · 본문), 마스킹 서비스가 받은 요청,
// Audit · SIEM 줄(시각과 지연 시간만 지운다). 대상 주소의 포트는 TARGET 으로 바꾼다.
func maskR9Transcript(t *testing.T) string {
	t.Helper()
	var mu sync.Mutex
	var targetSeen string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		names := make([]string, 0, len(r.Header))
		for k := range r.Header {
			names = append(names, k)
		}
		sort.Strings(names)
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s", r.Method, r.URL.RequestURI())
		for _, k := range names {
			fmt.Fprintf(&b, " %s=%q", k, r.Header[k])
		}
		fmt.Fprintf(&b, " body=%q", body)
		mu.Lock()
		targetSeen = b.String()
		mu.Unlock()

		w.Header()["Date"] = nil
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Pii-Masked-Total", "5") // 대상이 보낸 X-PII-* (가리지 않는 호출에서는 그대로 간다)
			w.Header().Set("X-Request-Id", "fixed-1")
			_, _ = io.WriteString(w, maskJSONBody)
		case "/text":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, maskTextBody)
		case "/png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = io.WriteString(w, "\x89PNG fictional "+maskMarker)
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer target.Close()
	host := strings.TrimPrefix(target.URL, "http://")
	m := newFakeMasker(t, maskLikeService)
	now := time.Now()
	withPAT(t, &fakePATs{owners: map[string]*patOwner{strings.TrimPrefix(testPATGood, "pat-"): goodOwner(now, 30)}}, now)

	type call struct {
		path, body string
	}
	u := func(p string) string { return `"url":"` + target.URL + p + `"` }
	on := []call{
		{"/", `{"method":"GET",` + u("/json") + `}`},
		{"/", `{"method":"GET",` + u("/json") + `,"mask":""}`},
		{"/", `{"method":"GET",` + u("/json") + `,"mask":"log"}`},
		{"/", `{"method":"GET",` + u("/text") + `,"mask":"log","wantsBinary":true}`},
		{"/", `{"method":"POST",` + u("/json?a=1") + `,"mask":"log","headers":{"Content-Type":"application/json","X-Caller":"fictional"},` +
			`"params":{"b":"2"},"auth":{"username":"fictional-user","password":"fictional-pass"},"data":"{\"q\":\"` + maskMarker + `\"}"}`},
		{"/", `{"method":"GET",` + u("/png") + `,"wantsBinary":true}`},
		{"/", `{"method":"GET",` + u("/png") + `,"mask":"log","wantsBinary":true}`},
		{"/", `{"method":"GET",` + u("/empty") + `,"mask":"log"}`},
		{"/", `{"method":"HEAD",` + u("/json") + `,"mask":"log"}`},
		{"/", `{"method":"GET",` + u("/json") + `,"mask":"LOG"}`},
		{"/", `{"method":"GET",` + u("/json") + `,"mask":"extended"}`},
		{"/cli", `{"method":"GET",` + u("/json") + `,"mask":"extended","accessToken":"` + testPATGood + `"}`},
		{"/cli", `{"method":"GET",` + u("/json") + `,"accessToken":"` + testPATGood + `"}`},
		{"/cli", `{"method":"GET",` + u("/json") + `,"mask":"log","accessToken":"` + testPATUnknown + `"}`},
	}
	off := []call{
		{"/", `{"method":"GET",` + u("/json") + `,"mask":"log"}`},
		{"/", `{"method":"GET",` + u("/json") + `}`},
	}

	var out strings.Builder
	run := func(label string, calls []call) {
		for i, c := range calls {
			mu.Lock()
			targetSeen = "(not called)"
			mu.Unlock()
			before := m.count()
			r := maskCallRaw(t, c.body, c.path)
			mu.Lock()
			gotTarget := targetSeen
			mu.Unlock()
			masker := "(not called)"
			if m.count() != before {
				s := m.last()
				masker = fmt.Sprintf("%s %s profile=%q content-type=%q content-encoding=%q authorization=%q body=%q",
					s.method, s.path, s.profile, s.contentType, s.contentEncoding, s.authorization, s.body)
			}
			audit := maskR9Latency.ReplaceAllString(maskR9Timestamp.ReplaceAllString(r.audit, `"$1":"T"`), `"latency_ms":0`)
			siem := maskR9Timestamp.ReplaceAllString(r.siem, `"$1":"T"`)
			fmt.Fprintf(&out, "== %s %d %s\nrequest: %s\nresponse: %d %s\ntarget: %s\nmasker: %s\naudit: %s\nsiem: %s\n",
				label, i+1, c.path, c.body, r.code, strings.TrimSpace(r.raw), gotTarget, masker, audit, siem)
		}
	}
	withMask(t, m.URL)
	run("masking on", on)
	withMask(t, "")
	run("masking off", off)
	return strings.ReplaceAll(out.String(), host, "TARGET")
}

func TestMaskDefaultUnsetMatchesR9(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "mask_r9_transcript.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got := maskR9Transcript(t) // withMask 는 PROXYSCOTCH_MASK_DEFAULT 가 없는 배포로 둔다
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := 0; i < len(g) || i < len(w); i++ {
		var gl, wl string
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if gl != wl {
			t.Fatalf("differs from r9 at line %d:\n got: %s\nwant: %s", i+1, gl, wl)
		}
	}
}
