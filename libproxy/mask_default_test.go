package libproxy

// [wasl] PROXYSCOTCH_MASK_DEFAULT(모든 호출을 서버가 정한 프로필로 가린다) 검증. 대상 API 와 마스킹 서비스는 httptest 가짜이고,
// 시험 데이터는 모두 지어낸 값이다.

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// withMaskDefault 는 마스킹 주소와 기본 프로필을 붙이고 테스트가 끝나면 되돌린다.
func withMaskDefault(t *testing.T, base, profile string) {
	t.Helper()
	withMask(t, base)
	maskDefault = profile
}

// withGoodPAT 는 /cli 경로가 testPATGood 을 받게 한다.
func withGoodPAT(t *testing.T) {
	t.Helper()
	now := time.Now()
	withPAT(t, &fakePATs{owners: map[string]*patOwner{strings.TrimPrefix(testPATGood, "pat-"): goodOwner(now, 30)}}, now)
}

// maskDefaultBody 는 mask 를 넣거나(absent 가 아니면) 빼고 만든 프록시 요청 JSON 이다.
func maskDefaultBody(url, mask string, absent, binary bool) string {
	body := `{"method":"GET","url":"` + url + `","accessToken":"` + testPATGood + `","wantsBinary":` + strconv.FormatBool(binary)
	if !absent {
		body += `,"mask":` + strconv.Quote(mask)
	}
	return body + "}"
}

// 기본 프로필이 있으면 mask 가 없거나, 비었거나, 기본 프로필과 같은 호출을 웹 경로와 /cli 모두에서 기본 프로필로 가린다.
func TestMaskDefaultMasksEveryCall(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMaskDefault(t, m.URL, "log")
	withGoodPAT(t)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}, "X-Pii-Profile": {"none"}}, maskJSONBody)
	want := strings.ReplaceAll(maskJSONBody, maskMarker, maskReplacement)
	for _, path := range []string{"/", "/cli"} {
		for _, c := range []struct {
			name   string
			mask   string
			absent bool
		}{{"mask absent", "", true}, {"mask empty", "", false}, {"mask equals default", "log", false}} {
			for _, binary := range []bool{false, true} {
				name := fmt.Sprintf("%s %s wantsBinary=%v", path, c.name, binary)
				before, targetBefore := m.count(), target.count()
				r := maskCallRaw(t, maskDefaultBody(target.URL+"/x", c.mask, c.absent, binary), path)
				resp := r.response(t)
				got := resp.Data
				if binary {
					got = decodeBinary(t, resp)
				}
				if got != want {
					t.Errorf("%s: data = %q, want %q", name, got, want)
				}
				if resp.Headers["x-pii-profile"] != "log" || resp.Headers["x-pii-masked-total"] != "1" || resp.Headers["content-length"] != strconv.Itoa(len(want)) {
					t.Errorf("%s: headers = %v", name, resp.Headers)
				}
				if m.count() != before+1 || m.last().profile != "log" || m.last().body != maskJSONBody {
					t.Errorf("%s: masking service calls %d→%d, last %+v", name, before, m.count(), m.last())
				}
				if target.count() != targetBefore+1 {
					t.Errorf("%s: target called %d times, want 1", name, target.count()-targetBefore)
				}
				a, keys := r.auditFields(t)
				if a["result"] != "ok" || a["mask_profile"] != "log" || a["masked_total"] != float64(1) || a["mask_default"] != true {
					t.Errorf("%s: audit line %s", name, r.audit)
				}
				if tail := strings.Join(keys[len(keys)-3:], ","); tail != "mask_profile,masked_total,mask_default" {
					t.Errorf("%s: mask fields must follow the existing fields, got %v", name, keys)
				}
				if s := siemFields(t, r.siem); s["result"] != "success" {
					t.Errorf("%s: siem result = %q", name, s["result"])
				}
				r.assertNoTargetBody(t, maskJSONBody)
			}
		}
	}
}

// 본문이 빈 응답(204, HEAD)은 기본 프로필이 있어도 마스킹 서비스를 부르지 않고 0건으로 친다.
func TestMaskDefaultEmptyBody(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMaskDefault(t, m.URL, "log")
	for _, c := range []struct {
		method string
		status int
	}{{"GET", http.StatusNoContent}, {"HEAD", http.StatusOK}} {
		target := newFakeMaskTarget(t, c.status, http.Header{"Content-Type": {"application/json"}}, "")
		r := maskCall(t, Request{Url: target.URL + "/x", Method: c.method}, "/")
		resp := r.response(t)
		if resp.Data != "" || resp.Headers["x-pii-profile"] != "log" || resp.Headers["x-pii-masked-total"] != "0" {
			t.Errorf("%s: %s", c.method, r.raw)
		}
		if a, _ := r.auditFields(t); a["mask_profile"] != "log" || a["masked_total"] != float64(0) || a["mask_default"] != true {
			t.Errorf("%s: audit line %s", c.method, r.audit)
		}
	}
	if m.count() != 0 {
		t.Errorf("masking service called %d times for empty bodies", m.count())
	}
}

// 기본 프로필과 다른 mask 는 웹 경로와 /cli 모두에서 대상 API 와 마스킹 서비스를 부르기 전에 거절한다.
func TestMaskDefaultRejectsOtherProfile(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMaskDefault(t, m.URL, "log")
	withGoodPAT(t)
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	const message = `(Proxy Error) Mask profile is set by this proxy: every response is masked with "log". Omit mask or set it to "log".`
	for _, path := range []string{"/", "/cli"} {
		for _, mask := range []string{"extended", "none", "lo", "log2", "LOG", " log", "../log?x=1", strings.Repeat("a", 33)} {
			for _, binary := range []bool{false, true} {
				name := fmt.Sprintf("%s mask=%q wantsBinary=%v", path, mask, binary)
				r := maskCallRaw(t, maskDefaultBody(target.URL+"/x", mask, false, binary), path)
				if got := r.errorMessage(t); got != message {
					t.Errorf("%s: message = %q, want %q", name, got, message)
				}
				a, _ := r.auditFields(t)
				if a["result"] != "denied_mask_profile" {
					t.Errorf("%s: audit result = %v, want denied_mask_profile", name, a["result"])
				}
				for _, k := range []string{"mask_profile", "masked_total", "mask_default"} {
					if _, ok := a[k]; ok {
						t.Errorf("%s: audit line has %s although no profile was used: %s", name, k, r.audit)
					}
				}
				if s := siemFields(t, r.siem); s["result"] != "denied" {
					t.Errorf("%s: siem result = %q, want denied", name, s["result"])
				}
				r.assertNoTargetBody(t, maskJSONBody)
			}
		}
	}
	if target.count() != 0 {
		t.Errorf("target called %d times for rejected profiles", target.count())
	}
	if m.count() != 0 {
		t.Errorf("masking service called %d times for rejected profiles", m.count())
	}
}

// 프로필 확인은 인증 다음이다. 인증에서 거부한 호출은 지금처럼 인증 거부이고, 기본 프로필이 있으면 요청의 mask 는 기록하지 않는다.
func TestMaskDefaultAfterAuth(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMaskDefault(t, m.URL, "log")
	withPAT(t, &fakePATs{owners: map[string]*patOwner{}}, time.Now())
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	for _, mask := range []string{"", "log", "extended"} {
		r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", AccessToken: testPATUnknown, Mask: mask}, "/cli")
		if got := r.errorMessage(t); !strings.Contains(got, "personal access token") {
			t.Errorf("mask=%q: message = %q, want the PAT denial", mask, got)
		}
		a, _ := r.auditFields(t)
		if a["result"] != "denied_pat" || a["mask_profile"] != nil || a["mask_default"] != nil {
			t.Errorf("mask=%q: audit line %s", mask, r.audit)
		}
	}
	if target.count() != 0 || m.count() != 0 {
		t.Errorf("target %d, masking service %d calls for denied requests", target.count(), m.count())
	}
}

// 대상 API 를 부르지 않는 경로(OPTIONS, POST 가 아닌 세션 지문 조회)는 기본 프로필이 있어도 같다.
func TestMaskDefaultLeavesNonProxyPaths(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	var before []string
	for _, profile := range []string{"", "log"} {
		withMaskDefault(t, m.URL, profile)
		var got []string
		for _, method := range []string{"OPTIONS", "GET"} {
			r := maskCallMethod(t, method, "", "/")
			if r.audit != "" || r.siem != "" {
				t.Errorf("%s wrote an audit line: %s %s", method, r.audit, r.siem)
			}
			got = append(got, fmt.Sprintf("%d %s", r.code, r.raw))
		}
		if before == nil {
			before = got
		} else if strings.Join(got, "\n") != strings.Join(before, "\n") {
			t.Errorf("non-proxy responses changed with a default profile:\n%v\n%v", before, got)
		}
	}
	if m.count() != 0 {
		t.Errorf("masking service called %d times", m.count())
	}
}

// decodeBinary 는 wantsBinary 응답의 base64 본문을 푼다.
func decodeBinary(t *testing.T, resp Response) string {
	t.Helper()
	b, err := base64.RawStdEncoding.DecodeString(resp.Data)
	if err != nil || !resp.IsBinary {
		t.Fatalf("wantsBinary: data is not base64 (isBinary=%v): %v", resp.IsBinary, err)
	}
	return string(b)
}

// 기본 프로필로 가리는 호출도 실패하면 원문 대신 프록시 오류로 답한다(마스킹 서비스의 거절 · 연결 실패 · 시간 초과 · 다른 프로필).
// 실패 경우 전부는 TestMaskFailuresNeverReturnTheBody 가 기본 프로필로도 돌린다. 여기서는 대상이 요청하지 않은 압축으로 보낸 본문을 본다.
func TestMaskDefaultCompressedBodyFails(t *testing.T) {
	m := newFakeMasker(t, maskLikeService)
	withMaskDefault(t, m.URL, "log")
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"br"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET", Headers: map[string]string{"Accept-Encoding": "br"}}, "/")
	if got := r.errorMessage(t); got != "(Proxy Error) Masking failed: unsupported_content_encoding" {
		t.Errorf("message = %q", got)
	}
	if a, _ := r.auditFields(t); a["result"] != "mask_error" || a["mask_profile"] != "log" || a["mask_default"] != true || a["masked_total"] != nil {
		t.Errorf("audit line %s", r.audit)
	}
	r.assertNoTargetBody(t, maskJSONBody)
}

// 시작 검증이 막는 설정(기본 프로필은 있는데 마스킹 서비스 주소가 없음)이라도, 그런 상태가 되면 원문을 내보내지 않고 대상 API 를 부르기 전에 끝낸다.
func TestMaskDefaultWithoutURLFailsClosed(t *testing.T) {
	withMaskDefault(t, "", "log")
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL + "/x", Method: "GET"}, "/")
	if got := r.errorMessage(t); got != "(Proxy Error) Masking is not enabled on this proxy." {
		t.Errorf("message = %q", got)
	}
	if target.count() != 0 {
		t.Errorf("target called %d times", target.count())
	}
	r.assertNoTargetBody(t, maskJSONBody)
}

func TestParseMaskDefault(t *testing.T) {
	const base = "https://masking.example.com"
	for _, c := range []struct {
		raw     string
		set     bool
		baseURL string
		want    string
	}{
		{"", false, "", ""},
		{"", false, base, ""},
		{"log", true, base, "log"},
		{"extended_v2-1", true, base, "extended_v2-1"},
		{strings.Repeat("a", 32), true, base, strings.Repeat("a", 32)},
	} {
		if got, err := parseMaskDefault(c.raw, c.set, c.baseURL); err != nil || got != c.want {
			t.Errorf("parseMaskDefault(%q, %v, %q) = %q, %v", c.raw, c.set, c.baseURL, got, err)
		}
	}
	for _, c := range []struct {
		raw, baseURL, mention string
	}{
		{"", base, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"LOG", base, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{" log", base, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"log\n", base, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"a b", base, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{strings.Repeat("a", 33), base, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"log", "", "PROXYSCOTCH_MASK_URL is empty"},
	} {
		if _, err := parseMaskDefault(c.raw, true, c.baseURL); err == nil || !strings.Contains(err.Error(), c.mention) {
			t.Errorf("parseMaskDefault(%q, true, %q): want an error with %q, got %v", c.raw, c.baseURL, c.mention, err)
		}
	}
}

// PROXYSCOTCH_MASK_DEFAULT 가 잘못됐으면 시작하지 않는다. initMaskFromEnv 는 log.Fatal 로 멈추므로
// 테스트 바이너리를 자식 프로세스로 다시 띄워 종료 코드를 본다.
func TestMaskDefaultRefusesStart(t *testing.T) {
	if os.Getenv("PROXYSCOTCH_MASK_INIT_CHILD") == "default" {
		initMaskFromEnv()
		fmt.Printf("STARTED default=%q\n", maskDefault)
		return
	}
	const base = "https://masking.example.com"
	unset := "\x00" // 환경 변수를 넣지 않는다
	for _, c := range []struct {
		name, url, def string
		start          bool
		want           string // 시작했으면 STARTED 줄, 아니면 출력에 있어야 하는 문구
	}{
		{"default with mask URL", base, "log", true, `STARTED default="log"`},
		{"default without mask URL", "", "log", false, "PROXYSCOTCH_MASK_URL is empty"},
		{"default set but empty", base, "", false, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"default upper case", base, "LOG", false, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"default with a space", base, "log ", false, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"default too long", base, strings.Repeat("a", 33), false, "PROXYSCOTCH_MASK_DEFAULT must be"},
		{"default with an invalid mask URL", "masking.example.com", "log", false, "PROXYSCOTCH_MASK_URL must be"},
		{"no default, masking on", base, unset, true, `STARTED default=""`},
		{"no default, masking off", "", unset, true, `STARTED default=""`},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestMaskDefaultRefusesStart$", "-test.count=1")
			cmd.Dir = dir // 자식이 만드는 logs 폴더를 임시 폴더에 둔다
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "PROXYSCOTCH_MASK_") {
					cmd.Env = append(cmd.Env, e)
				}
			}
			cmd.Env = append(cmd.Env, "PROXYSCOTCH_MASK_INIT_CHILD=default", "PROXYSCOTCH_MASK_URL="+c.url)
			if c.def != unset {
				cmd.Env = append(cmd.Env, "PROXYSCOTCH_MASK_DEFAULT="+c.def)
			}
			out, err := cmd.CombinedOutput()
			started := err == nil && strings.Contains(string(out), "STARTED")
			if started != c.start {
				t.Errorf("started = %v, want %v (err %v): %s", started, c.start, err, out)
			}
			if !strings.Contains(string(out), c.want) {
				t.Errorf("output should contain %q: %s", c.want, out)
			}
			if c.start && c.def == "log" && !strings.Contains(string(out), `every proxied call with profile "log"`) {
				t.Errorf("the startup log should say that every call is masked: %s", out)
			}
		})
	}
}
