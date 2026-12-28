package libproxy

// [wasl] 이름 찾기를 켜는 PROXYSCOTCH_MASK_NAMES 검증. 값은 모두 지어낸 것이다.

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMaskNames(t *testing.T) {
	for _, c := range []struct {
		name   string
		on     bool
		status []string // 마스킹 서비스가 답한 X-PII-Names
		query  string
		audit  string // Audit 줄의 mask_names. 비어 있으면 키가 없다
	}{
		{"off", false, nil, "profile=extended", ""},
		{"off, and the service sends a status", false, []string{"complete"}, "profile=extended", ""},
		{"complete", true, []string{"complete"}, "profile=extended&names=on", "complete"},
		{"unjudged", true, []string{"unjudged"}, "profile=extended&names=on", "unjudged"},
		{"partial", true, []string{"partial"}, "profile=extended&names=on", "partial"},
		{"partial-unjudged", true, []string{"partial-unjudged"}, "profile=extended&names=on", "partial-unjudged"},
		{"failed", true, []string{"failed"}, "profile=extended&names=on", "failed"},
		{"no status", true, nil, "profile=extended&names=on", "missing"},
		{"other status", true, []string{"Sara Haddad"}, "profile=extended&names=on", "unknown"},
		{"two of them", true, []string{"complete", "failed"}, "profile=extended&names=on", "unknown"},
	} {
		for _, path := range []string{"/", "/cli"} {
			t.Run(c.name+" "+path, func(t *testing.T) {
				query := ""
				m := newFakeMasker(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
					query = r.URL.RawQuery
					for _, s := range c.status {
						w.Header().Add("X-PII-Names", s)
					}
					maskLikeService(w, r, body)
				})
				withMaskDefault(t, m.URL, "extended")
				withGoodPAT(t)
				maskNames = c.on
				target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
				r := maskCall(t, Request{Url: target.URL, Method: "GET", AccessToken: testPATGood}, path)
				resp := r.response(t)
				if resp.Data != strings.ReplaceAll(maskJSONBody, maskMarker, maskReplacement) {
					t.Errorf("data = %s", resp.Data)
				}
				if _, ok := resp.Headers["x-pii-names"]; ok {
					t.Error("the caller got X-PII-Names")
				}
				if query != c.query {
					t.Errorf("query = %q, want %q", query, c.query)
				}
				fields, _ := r.auditFields(t)
				if got, ok := fields["mask_names"]; ok != (c.audit != "") || ok && got != c.audit {
					t.Errorf("mask_names = %v, want %q", got, c.audit)
				}
				if fields["result"] != "ok" || strings.Contains(r.siem, "mask_names") || strings.Contains(r.audit+r.siem+r.logs, "Sara") {
					t.Errorf("records: %s\n%s\n%s", r.audit, r.siem, r.logs)
				}
			})
		}
	}
}

// 이름 찾기를 켰어도 원문을 통과시킨 본문과 빈 본문에는 상태가 없는 것이 맞다.
func TestMaskNamesNoneExpected(t *testing.T) {
	for name, body := range map[string]string{"passthrough": maskJSONBody, "empty": ""} {
		t.Run(name, func(t *testing.T) {
			m := newFakeMasker(t, maskReplyPassthrough("true"))
			withMaskDefault(t, m.URL, "extended")
			maskNames = true
			target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, body)
			r := maskCall(t, Request{Url: target.URL, Method: "GET"}, "/")
			r.response(t)
			if fields, _ := r.auditFields(t); fields["mask_names"] != nil {
				t.Errorf("mask_names = %v, want none", fields["mask_names"])
			}
		})
	}
}

// 마스킹 서비스에 이름 찾기가 없으면 원문 없이 실패한다.
func TestMaskNamesUnavailable(t *testing.T) {
	m := newFakeMasker(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		maskReplyError(w, http.StatusBadRequest, "names_unavailable")
	})
	withMaskDefault(t, m.URL, "extended")
	maskNames = true
	target := newFakeMaskTarget(t, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, maskJSONBody)
	r := maskCall(t, Request{Url: target.URL, Method: "GET"}, "/")
	if got := r.errorMessage(t); got != "(Proxy Error) Masking failed: names_unavailable" {
		t.Errorf("message = %q", got)
	}
	r.assertNoTargetBody(t, maskJSONBody)
}

// 값이 잘못됐으면 시작하지 않는다. TestMaskDefaultRefusesStart 처럼 테스트 바이너리를 자식 프로세스로 띄운다.
func TestMaskNamesRefusesStart(t *testing.T) {
	if os.Getenv("PROXYSCOTCH_MASK_INIT_CHILD") == "names" {
		initMaskFromEnv()
		fmt.Printf("STARTED names=%v\n", maskNames)
		return
	}
	const base = "https://masking.example.com"
	unset := "\x00"
	for _, c := range []struct {
		name, url, names string
		start            bool
		want             string
	}{
		{"on", base, "on", true, "STARTED names=true"},
		{"off", base, "off", true, "STARTED names=false"},
		{"unset", base, unset, true, "STARTED names=false"},
		{"off without mask URL", "", "off", true, "STARTED names=false"},
		{"on without mask URL", "", "on", false, "PROXYSCOTCH_MASK_URL is empty"},
		{"empty", base, "", false, "PROXYSCOTCH_MASK_NAMES must be on or off"},
		{"true", base, "true", false, "PROXYSCOTCH_MASK_NAMES must be on or off"},
		{"upper case", base, "ON", false, "PROXYSCOTCH_MASK_NAMES must be on or off"},
		{"space", base, "on ", false, "PROXYSCOTCH_MASK_NAMES must be on or off"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestMaskNamesRefusesStart$", "-test.count=1")
			cmd.Dir = t.TempDir() // 자식이 만드는 logs 폴더를 임시 폴더에 둔다
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "PROXYSCOTCH_MASK_") {
					cmd.Env = append(cmd.Env, e)
				}
			}
			cmd.Env = append(cmd.Env, "PROXYSCOTCH_MASK_INIT_CHILD=names", "PROXYSCOTCH_MASK_URL="+c.url)
			if c.names != unset {
				cmd.Env = append(cmd.Env, "PROXYSCOTCH_MASK_NAMES="+c.names)
			}
			out, err := cmd.CombinedOutput()
			if started := err == nil && strings.Contains(string(out), "STARTED"); started != c.start || !strings.Contains(string(out), c.want) {
				t.Errorf("started = %v, want %v with %q (err %v): %s", started, c.start, c.want, err, out)
			}
			if strings.Contains(string(out), "names=on (PROXYSCOTCH_MASK_NAMES)") != (c.want == "STARTED names=true") {
				t.Errorf("the startup log should say names=on only when it is: %s", out)
			}
		})
	}
}
