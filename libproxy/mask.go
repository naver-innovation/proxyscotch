package libproxy

// [wasl] 프록시한 호출의 응답 본문을 마스킹 서비스로 가린다.
//
// 어느 호출을 어느 프로필로 가릴지는 PROXYSCOTCH_MASK_DEFAULT 로 정한다. 웹 경로와 CLI · CI 경로(/cli)가 같다.
//   - PROXYSCOTCH_MASK_DEFAULT(마스킹 프로필 이름)를 설정하면 대상 API 로 프록시하는 모든 호출의 응답 본문을 그 프로필로 가린다.
//     프로필은 서버가 정하고, 호출자가 가리기를 끄는 길은 없다. 요청 JSON 의 mask 가 없거나, 비었거나, 기본 프로필과 같으면
//     기본 프로필로 가린다. 다른 이름이면 대상 API 를 부르기 전에 거절한다(result=denied_mask_profile, SIEM 줄에서는 denied) -
//     호출자가 더 약한 프로필을 골라 덜 가리는 길을 막는다. 문구는 서버가 프로필을 정한다는 것과 받는 이름을 알린다:
//     "(Proxy Error) Mask profile is set by this proxy: every response is masked with "<기본 프로필>". Omit mask or set it to "<기본 프로필>"."
//     설정했는데 빈 값이거나, 프로필 이름 형식이 틀리거나, PROXYSCOTCH_MASK_URL 이 비어 있으면 시작하지 않는다(조용히 꺼진 채로 뜨지 않게).
//   - 설정하지 않으면 호출자가 요청 JSON 에 mask(프로필 이름, 예: log · extended)를 넣은 호출만 가린다. mask 가 없거나 빈 문자열이면
//     원문을 돌려주고 마스킹 서비스를 부르지 않는다.
//   - 대상 API 를 부르지 않는 경로(OPTIONS, POST 가 아닌 세션 지문 조회, /health, /metrics)와, 대상 API 를 부르기 전에 끝나는
//     거부(출처 · 토큰 · PAT · 목적지)는 가리기와 관계없이 지금과 같다. 프로필 확인은 인증 다음, 대상 API 를 부르기 전에 한다.
//   - PROXYSCOTCH_MASK_URL: 마스킹 서비스의 기준 주소(http 또는 https, 예: https://masking.example.com).
//     비어 있으면 기능이 꺼져 있고, mask 가 든 요청은 대상 API 를 부르기 전에 오류로 끝낸다(가려 달라고 했는데 가릴 수 없다).
//   - PROXYSCOTCH_MASK_TIMEOUT: 마스킹 호출 1건의 시간 상한(Go duration, 기본 6s - 마스킹 서비스 자체 상한이 5초다).
//   - PROXYSCOTCH_MASK_NAMES: on 이면 모든 마스킹 호출에 names=on 을 붙여 문장 속의 사람 이름도 찾게 한다. off 이거나 없으면 붙이지 않는다.
//     그 밖의 값(빈 값도)이거나, on 인데 PROXYSCOTCH_MASK_URL 이 비어 있으면 시작하지 않는다. 마스킹 서비스에 이름 찾기가 없으면
//     본문이 있는 가리는 호출이 모두 "(Proxy Error) Masking failed: names_unavailable" 로 끝난다.
//     이름을 다 읽지 못한 답(X-PII-Names 가 partial, failed 등)도 성공이다 - 프로필의 규칙은 이미 걸려 있다. 어디까지 읽었는지는
//     Audit 줄의 mask_names 에만 남기고 호출자에게는 넘기지 않는다. 가린 본문인데 X-PII-Names 가 없으면 missing, 모르는 값이면 unknown 이다.
//   - PROXYSCOTCH_MASK_TOKEN_FILE: 마스킹 서비스에 보낼 호출자 키(원래 키)가 든 파일 경로. 앞뒤 공백과 줄바꿈은 뗀다.
//     시작할 때 한 번 읽고, 설정했는데 읽을 수 없거나 비었으면 시작하지 않는다. 키는 마스킹 호출에만 Authorization: Bearer <키> 로
//     싣고 대상 API 로는 보내지 않으며, 로그와 오류 문구에 남기지 않는다. 파일이 바뀌어도 다시 읽지 않으므로 키를 바꾸면 다시 띄운다.
//     설정하지 않으면 헤더를 보내지 않는다 - 인증을 요구하는 마스킹 서비스는 401 을 주므로 결과는 실패이고 원문은 나가지 않는다.
//   - 프로필 이름은 [a-z0-9_-]{1,32} 만 받는다. 기본 프로필이 없을 때 요청의 mask 가 이 꼴이 아니면 대상 API 를 부르기 전에 오류로 끝낸다.
//   - 가리는 호출은 대상에 보내기 전에 요청 헤더 Range · If-Range · Accept-Encoding 을 지운다.
//     Range · If-Range 를 지우는 것은 본문을 몇 바이트씩 나눠 받으면 마스킹 서비스가 조각마다 따로 가려서 아무것도 찾지 못하고,
//     조각을 이어 붙이면 원문이 다시 나오기 때문이다. 그래도 대상이 206 을 주거나 Content-Range 를 보내면(일부만 온 본문)
//     마스킹 서비스를 부르지 않고 실패로 끝낸다: "(Proxy Error) Masking failed: partial_content".
//     Accept-Encoding 을 지우는 것은 호출자가 정하면 Go 클라이언트가 응답을 풀지 않아, 압축된 본문을 마스킹 서비스가 거절하고
//     호출자는 오류를 받기 때문이다. 지우면 Go 클라이언트가 gzip 을 직접 요청하고 gzip 으로 온 본문을 풀어 주므로(이때 대상 응답의
//     Content-Encoding 과 Content-Length 는 지워진다) 호출자는 가린 본문을 받는다. 가리지 않는 호출은 Accept-Encoding 을 그대로 보낸다.
//   - 대상 응답 본문을 다 읽은 직후, banned-outputs 치환과 base64 변환(wantsBinary)보다 앞에서 POST <주소>/v1/mask?profile=<프로필> 로
//     본문을 넘긴다. 대상의 상태 코드와 관계없이 부른다(오류 응답에도 개인정보가 있을 수 있다). 본문이 비었으면 부르지 않고 0건으로 친다.
//     대상 응답의 Content-Type 과 Content-Encoding(값 전부)을 그대로 넘긴다. 처리 방식은 마스킹 서비스가 정한다.
//     응답을 준 API 의 메서드와 쿼리 없는 주소를 X-PII-API 로 알린다(maskapi.go).
//     압축된 채로 온 본문은 마스킹 서비스가 415 로 거절하므로 오류다. 가리는 호출은 Accept-Encoding 을 지우므로, 압축된 채로 오는 것은
//     대상이 요청하지 않은 압축(br, deflate 등)을 보낸 경우다 - Go 클라이언트는 자기가 요청한 gzip 만 푼다.
//     JSON · 글이 아닌 본문(이진 응답)은 마스킹 서비스 설정에 따라 415 로 거절하거나(오류) 원문을 통과시킨다(X-PII-Passthrough: true,
//     아래 Audit 줄). 거절하는 설정에서 기본 프로필이 있으면 이진 응답(파일 내려받기 등)도 모두 실패가 된다 - 가리지 못한 본문은
//     마스킹 서비스가 통과시켰다고 알린 경우 말고는 내보내지 않는다.
//   - 상태 200 이고 X-PII-Profile 이 정확히 한 번 와서 이 호출의 프로필과 같고, X-PII-Passthrough 가 없거나 정확히 한 번 true 또는 false 로
//     올 때만 성공이다. 그 밖의 모든 경우(연결 실패, 시간 초과, 200 이 아닌 상태, 프로필 불일치, X-PII-Profile 이 없거나 두 번 이상 옴,
//     X-PII-Passthrough 가 두 번 이상 오거나 true · false 가 아님, 응답을 읽다 실패)는 프록시 오류 본문으로 답하고
//     대상 본문은 어떤 부분도 내보내지 않는다. 문구에는 실패했다는 것과 마스킹 서비스의 오류 코드만 싣는다:
//     "(Proxy Error) Masking failed: <코드>", 코드가 없으면 "(Proxy Error) Masking failed.".
//     401 은 키 문제임을 알 수 있게 상태를 붙인다: "(Proxy Error) Masking failed: <코드, 없으면 unauthorized> (401)".
//   - 돌려주는 headers: 대상이 보낸 X-PII-* 는 지우고(호출자가 이 헤더를 믿을 수 있게) 마스킹 응답의 X-PII-Profile · X-PII-Masked-Total ·
//     X-PII-Masked · X-PII-Passthrough 를 넣는다(다른 헤더처럼 이름은 소문자). 본문이 비어 부르지 않았으면 X-PII-Profile 과
//     X-PII-Masked-Total: 0 을 넣는다. Content-Length 는 가린 본문의 길이로 고친다(본문이 비어 바뀌지 않았으면 그대로 둔다 -
//     HEAD 의 Content-Length 는 GET 본문의 길이다). 그 밖의 헤더는 마스킹 서비스로 보내지 않는다.
//     로그인 쿠키와 토큰의 값은 이 파일의 설정과 관계없이 모든 호출에서 이 프로세스가 가린다(headermask.go).
//   - 가리는 호출의 statusText 는 대상이 보낸 사유 문구 대신 http.StatusText(상태 코드)로 둔다(모르는 코드면 빈 문자열).
//     사유 문구는 대상이 마음대로 쓰는 글이라 값이 실려 나갈 수 있다(가리지 않는 호출은 토큰류의 값만 가린다). upstream 오류 문구(대상에 닿지 못했거나 HTTP 가 아닌 응답)는
//     Go 오류를 싣되 주소에 든 토큰류의 값을 가리고 원인은 아는 문구만 싣는다(headermask.go).
//   - Audit 줄에 mask_profile 과 masked_total(가린 건수, 가렸을 때만)을 더한다. 실패는 result=mask_error 이고 SIEM 줄에서는 error 다.
//     mask_profile 은 이 호출에 쓴 프로필이다. 기본 프로필이 없으면 요청한 프로필(형식이 맞을 때만)이고, 있으면 기본 프로필이다.
//     기본 프로필이 있을 때 요청의 mask 는 쓰지 않으므로 기록하지 않고, 프로필을 정하기 전에 끝난 호출(인증 거부, 다른 프로필 거절)에는
//     mask_profile 이 없다. 기본 프로필로 가린 호출에는 mask_default: true 를 더한다 - 설정은 바뀌고 기록은 오래 남으므로,
//     그 호출을 서버가 정한 프로필로 가렸는지(호출자가 끄거나 고를 수 없었는지)를 그때의 배포 설정을 찾지 않고 줄 하나로 알 수 있게 한다.
//     기본 프로필이 없는 배포의 줄은 지금과 같다.
//     마스킹 서비스가 원문을 통과시켰다고 알린 호출(X-PII-Passthrough: true)에는 mask_passthrough: true 를 더한다. 통과한 응답도
//     X-PII-Masked-Total 은 0 이라, masked_total 만으로는 가리지 않은 원문을 받은 호출과 가렸는데 0건인 호출을 구분할 수 없다.
//     SIEM 줄에는 싣지 않는다 - 정해진 수집 계약 형식이고(키 7개), result 는 통과 여부와 관계없이 지금 규칙대로 정하며,
//     통과 여부는 rid 로 이 Audit 줄을 찾아 본다.
//     본문 · 가린 값 · 탐지된 값 · 키는 어디에도 기록하지 않는다.
//   - 마스킹 호출은 HTTP(S)_PROXY(egress 프록시)를 타지 않고 바로 붙는다. 주소는 클러스터 안 서비스 주소나 내부 도메인일 수 있다.
//     리다이렉트는 따라가지 않는다.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	maskURL     string // 마스킹 서비스의 기준 주소(끝의 / 없음). 비어 있으면 마스킹이 꺼져 있다
	maskTimeout = 6 * time.Second
	maskToken   string // 마스킹 서비스에 보낼 호출자 키. 비어 있으면 Authorization 헤더를 보내지 않는다. 어디에도 기록하지 않는다
	maskDefault string // 모든 호출에 쓰는 프로필(PROXYSCOTCH_MASK_DEFAULT). 비어 있으면 mask 를 요청한 호출만 가린다
	maskNames   bool   // 마스킹 호출에 names=on 을 붙인다(PROXYSCOTCH_MASK_NAMES)
	maskClient  = &http.Client{
		Transport: maskTransport(),
		// 3xx 도 200 이 아니므로 실패다. 따라가면 본문을 다른 곳에 다시 보낼 수 있다.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	maskProfileName = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	maskErrorCode   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

	// 마스킹 응답에서 호출자에게 넘기는 헤더
	maskResponseHeaders = []string{"X-PII-Profile", "X-PII-Masked-Total", "X-PII-Masked", "X-PII-Passthrough"}

	// 이름 찾기가 어디까지 했는지 알리는 X-PII-Names 의 값. Audit 줄에는 이 낱말만 남긴다
	maskNamesStatus = map[string]bool{"complete": true, "unjudged": true, "partial": true, "partial-unjudged": true, "failed": true}
)

// maskTransport 는 기본 transport 에서 프록시만 뺀다. 마스킹 서비스는 egress 프록시(목적지 allowlist)를 거치지 않고 바로 부른다.
func maskTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return t
}

// parseMaskEnv 는 PROXYSCOTCH_MASK_URL · PROXYSCOTCH_MASK_TIMEOUT 값을 확인한다. 주소가 비어 있으면 꺼진 것이다.
func parseMaskEnv(rawURL, rawTimeout string) (string, time.Duration, error) {
	timeout := 6 * time.Second
	if rawURL == "" {
		return "", timeout, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", 0, fmt.Errorf("PROXYSCOTCH_MASK_URL must be an http(s) base URL such as https://masking.example.com, got %q", rawURL)
	}
	if rawTimeout != "" {
		d, err := time.ParseDuration(rawTimeout)
		if err != nil || d <= 0 {
			return "", 0, fmt.Errorf("PROXYSCOTCH_MASK_TIMEOUT must be a positive duration such as 6s, got %q", rawTimeout)
		}
		timeout = d
	}
	return strings.TrimRight(rawURL, "/"), timeout, nil
}

// parseMaskDefault 는 PROXYSCOTCH_MASK_DEFAULT 를 확인한다. set 은 환경 변수가 있는지다(빈 값도 있는 것이다).
// 빈 값, 형식이 틀린 이름, 마스킹 서비스 주소 없이 기본 프로필만 있는 설정은 오류다 - 모든 호출을 가리려는 배포가
// 조용히 가리지 않는 채로, 또는 모든 호출이 실패하는 채로 뜨지 않게 한다. 비어 있는 값을 꺼짐으로 읽지 않는 것은 차트가 값을 빠뜨려
// 빈 문자열을 넣은 경우를 잡으려는 것이다. 끄려면 환경 변수를 지운다.
func parseMaskDefault(raw string, set bool, baseURL string) (string, error) {
	if !set {
		return "", nil
	}
	if !maskProfileName.MatchString(raw) {
		return "", fmt.Errorf("PROXYSCOTCH_MASK_DEFAULT must be a masking profile name of 1-32 characters of a-z, 0-9, _ and -, got %q (unset it to mask only calls that ask for it)", raw)
	}
	if baseURL == "" {
		return "", fmt.Errorf("PROXYSCOTCH_MASK_DEFAULT is %q but PROXYSCOTCH_MASK_URL is empty; set PROXYSCOTCH_MASK_URL to the masking service", raw)
	}
	return raw, nil
}

// parseMaskNames 는 PROXYSCOTCH_MASK_NAMES 를 확인한다. set 은 환경 변수가 있는지다. 빈 값을 꺼짐으로 읽지 않는 까닭은 parseMaskDefault 와 같다.
func parseMaskNames(raw string, set bool, baseURL string) (bool, error) {
	switch {
	case !set || raw == "off":
		return false, nil
	case raw != "on":
		return false, fmt.Errorf("PROXYSCOTCH_MASK_NAMES must be on or off, got %q", raw)
	case baseURL == "":
		return false, fmt.Errorf("PROXYSCOTCH_MASK_NAMES is on but PROXYSCOTCH_MASK_URL is empty; set PROXYSCOTCH_MASK_URL to the masking service")
	}
	return true, nil
}

// readMaskToken 은 PROXYSCOTCH_MASK_TOKEN_FILE 의 키를 읽는다. 앞뒤 공백과 줄바꿈은 뗀다. 오류 문구에 파일 내용은 싣지 않는다.
func readMaskToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("PROXYSCOTCH_MASK_TOKEN_FILE could not be read: %v", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("PROXYSCOTCH_MASK_TOKEN_FILE %q is empty", path)
	}
	return token, nil
}

// initMaskFromEnv 는 PROXYSCOTCH_MASK_URL 이 있을 때만 마스킹을 켠다. 값이 잘못됐거나, PROXYSCOTCH_MASK_TOKEN_FILE 을 설정했는데
// 읽을 수 없거나 비었거나, PROXYSCOTCH_MASK_DEFAULT 나 PROXYSCOTCH_MASK_NAMES 가 잘못됐으면 기동을 멈춘다(조용히 꺼진 채로, 또는 키 없이 뜨지 않게).
func initMaskFromEnv() {
	u, timeout, err := parseMaskEnv(os.Getenv("PROXYSCOTCH_MASK_URL"), os.Getenv("PROXYSCOTCH_MASK_TIMEOUT"))
	if err != nil {
		ErrorLogger.Fatal(sanitizeLogInput(err.Error()))
	}
	rawDefault, defaultSet := os.LookupEnv("PROXYSCOTCH_MASK_DEFAULT")
	profile, err := parseMaskDefault(rawDefault, defaultSet, u)
	if err != nil {
		ErrorLogger.Fatal(sanitizeLogInput(err.Error()))
	}
	rawNames, namesSet := os.LookupEnv("PROXYSCOTCH_MASK_NAMES")
	names, err := parseMaskNames(rawNames, namesSet, u)
	if err != nil {
		ErrorLogger.Fatal(sanitizeLogInput(err.Error()))
	}
	token := ""
	if path := os.Getenv("PROXYSCOTCH_MASK_TOKEN_FILE"); path != "" {
		if token, err = readMaskToken(path); err != nil {
			ErrorLogger.Fatal(sanitizeLogInput(err.Error()))
		}
	}
	maskURL, maskTimeout, maskToken, maskDefault, maskNames = u, timeout, token, profile, names
	if maskURL != "" {
		key := "no key (PROXYSCOTCH_MASK_TOKEN_FILE is not set)"
		if maskToken != "" {
			key = "key from PROXYSCOTCH_MASK_TOKEN_FILE"
		}
		which := "for calls that ask for it"
		if maskDefault != "" {
			which = fmt.Sprintf("for every proxied call with profile %q (PROXYSCOTCH_MASK_DEFAULT; other profiles are rejected)", maskDefault)
		}
		if maskNames {
			key += ", names=on (PROXYSCOTCH_MASK_NAMES)"
		}
		InfoLogger.Printf("Response masking enabled %s: %s, timeout %s, %s", which, logURL(maskURL), maskTimeout, key)
	}
}

// maskAuditProfile 은 요청을 풀자마자 Audit 줄에 남길, 요청한 프로필 이름이다. 형식이 맞지 않는 값은 클라이언트가 보낸 임의의
// 문자열이라 남기지 않는다. 기본 프로필이 있으면 요청한 이름은 쓰지 않으므로 남기지 않는다 - 쓴 프로필은 maskProfileFor 가 남긴다.
func maskAuditProfile(profile string) string {
	if maskDefault == "" && maskProfileName.MatchString(profile) {
		return profile
	}
	return ""
}

// maskProfileFor 는 이 호출의 응답 본문을 가릴 프로필을 정한다. 빈 문자열이면 가리지 않는다. 인증 다음, 대상 API 를 부르기 전에 부른다.
// 받을 수 없는 요청이면 Audit result 와 호출자에게 돌려줄 오류 문구를 돌려준다(그때 프로필은 비어 있다).
//   - 기본 프로필이 있으면 mask 가 없거나, 비었거나, 기본 프로필과 같을 때 기본 프로필이다. 다른 이름은 거절한다.
//   - 없으면 mask 를 그대로 쓴다(r9 와 같다).
func maskProfileFor(a *auditRecord, requested string) (profile, result, message string) {
	if maskDefault == "" {
		if requested == "" {
			return "", "", ""
		}
		if message := checkMaskRequest(requested); message != "" {
			return "", "mask_error", message
		}
		return requested, "", ""
	}
	if requested != "" && requested != maskDefault {
		return "", "denied_mask_profile", fmt.Sprintf("Mask profile is set by this proxy: every response is masked with %q. Omit mask or set it to %q.", maskDefault, maskDefault)
	}
	// 시작할 때 확인했지만, 가릴 수 없는 설정이면 원문을 내보내지 않도록 여기서도 막는다
	if message := checkMaskRequest(maskDefault); message != "" {
		return "", "mask_error", message
	}
	a.maskProfile, a.maskDefault = maskDefault, true
	return maskDefault, "", ""
}

// checkMaskRequest 는 mask 를 요청한 호출을 대상 API 를 부르기 전에 확인한다. 가릴 수 없으면 오류 문구를, 아니면 빈 문자열을 돌려준다.
func checkMaskRequest(profile string) string {
	if !maskProfileName.MatchString(profile) {
		return "Invalid mask profile; use 1-32 characters of a-z, 0-9, _ and -."
	}
	if maskURL == "" {
		return "Masking is not enabled on this proxy."
	}
	return ""
}

// maskError 는 마스킹 실패다. code 는 마스킹 서비스의 오류 코드(없으면 빈 문자열)로 호출자에게 가는 문구에 실린다.
// status 는 마스킹 서비스가 준 상태 코드이고 401 일 때만 문구에 싣는다. reason 은 서버 로그용이다.
// 어느 것에도 본문, 마스킹 응답의 내용, 키를 담지 않는다.
type maskError struct {
	code   string
	status int
	reason string
}

func (e *maskError) Error() string {
	if e.code != "" {
		return e.reason + " (" + e.code + ")"
	}
	return e.reason
}

// message 는 호출자에게 돌려주는 문구다. 실패했다는 것과 마스킹 서비스의 오류 코드만 싣는다.
// 401 은 키를 고쳐야 하는 실패라 그렇다는 것을 알 수 있게 상태를 붙인다.
func (e *maskError) message() string {
	switch {
	case e.status == http.StatusUnauthorized:
		code := e.code
		if code == "" {
			code = "unauthorized"
		}
		return "Masking failed: " + code + " (401)"
	case e.code != "":
		return "Masking failed: " + e.code
	}
	return "Masking failed."
}

// maskStrippedRequestHeaders 는 가리는 호출에서 대상에 보내지 않는 요청 헤더다.
//   - Range, If-Range: 일부만 받은 본문은 가릴 수 없다.
//   - Accept-Encoding: 호출자가 정하면 Go 클라이언트가 응답을 풀지 않아, 압축된 채로 온 본문을 마스킹 서비스가 거절한다.
//     지우면 Go 클라이언트(targetTransport, DisableCompression 꺼짐)가 gzip 을 직접 요청하고, gzip 으로 온 본문을 풀고
//     Content-Encoding 과 Content-Length 를 지운다. 요청하지 않은 압축(br, deflate 등)은 풀지 않으므로 지금처럼 마스킹 서비스가 거절한다.
var maskStrippedRequestHeaders = []string{"Range", "If-Range", "Accept-Encoding"}

// stripMaskRequestHeaders 는 가리는 호출의 대상 요청에서 maskStrippedRequestHeaders 를 지운다.
// Header.Set 이 이름을 정규화하므로 대소문자 변형도 지워진다.
func stripMaskRequestHeaders(h http.Header) {
	for _, k := range maskStrippedRequestHeaders {
		h.Del(k)
	}
}

// maskResponse 는 대상 응답 본문을 마스킹 서비스가 가린 본문으로 바꾸고, 돌려줄 headers(headerToArray 결과)를 고친다.
// api 는 응답을 준 요청의 maskAPI 값이고 비어 있을 수 있다.
// 오류를 돌려주면 원문은 어디에도 내보내지 말고 오류의 message() 로 답한다.
// 대상이 일부만 보냈으면(206 또는 Content-Range) 마스킹 서비스를 부르지 않고 실패다 - 조각마다 따로 가리면 값을 찾지 못한다.
func maskResponse(ctx context.Context, a *auditRecord, profile, api string, status int, upstream http.Header, body []byte, headers map[string]string) ([]byte, *maskError) {
	if status == http.StatusPartialContent || len(upstream.Values("Content-Range")) > 0 {
		return nil, &maskError{code: "partial_content", reason: "target sent a partial response (206 or Content-Range)"}
	}
	masked, pii, names, err := callMaskService(ctx, profile, api, upstream, body)
	if err != nil {
		return nil, err
	}
	for k := range headers {
		if strings.HasPrefix(strings.ToLower(k), "x-pii-") {
			delete(headers, k)
		}
	}
	for k, v := range pii {
		headers[k] = v
	}
	if _, ok := headers["content-length"]; ok && len(body) > 0 {
		headers["content-length"] = strconv.Itoa(len(masked))
	}
	if n, err := strconv.Atoi(pii["x-pii-masked-total"]); err == nil {
		a.maskedTotal = &n
	}
	// callMaskService 가 값을 확인했다(없음, true, false 중 하나)
	a.maskNames = names
	a.maskPassthrough = pii["x-pii-passthrough"] == "true"
	return masked, nil
}

// newMaskRequest 는 마스킹 서비스로 보내는 요청을 만든다. 마스킹 호출은 모두 이 함수로 만든다.
// 호출자 키(Authorization: Bearer)는 여기서만 싣는다 - 대상 API 로 가는 요청은 따로 만들므로 키가 실리지 않는다.
func newMaskRequest(ctx context.Context, profile, api string, upstream http.Header, body []byte) (*http.Request, error) {
	target := maskURL + "/v1/mask?profile=" + url.QueryEscape(profile)
	if maskNames {
		target += "&names=on"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"Content-Type", "Content-Encoding"} {
		if v := upstream.Values(k); len(v) > 0 {
			req.Header[k] = append([]string(nil), v...)
		}
	}
	if api != "" {
		req.Header.Set(maskAPIHeader, api)
	}
	if maskToken != "" {
		req.Header.Set("Authorization", "Bearer "+maskToken)
	}
	return req, nil
}

// callMaskService 는 본문을 마스킹 서비스에 한 번 넘겨 가린 본문과 넘겨줄 X-PII-* 헤더(소문자 이름)를 받는다.
// names 는 이름 찾기를 켰을 때 그 상태 한 낱말이다(통과한 본문이나 빈 본문에는 없다).
func callMaskService(ctx context.Context, profile, api string, upstream http.Header, body []byte) (out []byte, pii map[string]string, names string, failed *maskError) {
	if len(body) == 0 {
		return body, map[string]string{"x-pii-profile": profile, "x-pii-masked-total": "0"}, "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, maskTimeout)
	defer cancel()
	req, err := newMaskRequest(ctx, profile, api, upstream, body)
	if err != nil {
		return nil, nil, "", &maskError{reason: logErr(err).Error()}
	}
	resp, err := maskClient.Do(req)
	if err != nil {
		return nil, nil, "", &maskError{reason: logErr(err).Error()}
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			ErrorLogger.Printf("Failed to close masking response body: %v", err)
		}
	}()
	out, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, "", &maskError{reason: "reading the masking response: " + err.Error()}
	}
	if resp.StatusCode != http.StatusOK {
		reason := "masking service answered " + strconv.Itoa(resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized && maskToken == "" {
			reason += " (PROXYSCOTCH_MASK_TOKEN_FILE is not set)"
		}
		return nil, nil, "", &maskError{code: maskServiceErrorCode(out), status: resp.StatusCode, reason: reason}
	}
	// 정확히 한 번 와서 같을 때만 믿는다. 두 번 오면 Get 은 첫 값만 보므로, 다른 값이 함께 와도 통과해 버린다.
	if got := resp.Header.Values("X-PII-Profile"); len(got) != 1 || got[0] != profile {
		return nil, nil, "", &maskError{reason: "masking service did not answer with exactly one X-PII-Profile equal to the requested profile"}
	}
	// 원문을 통과시켰는지도 같은 기준으로 본다. 두 번 오거나 true · false 가 아니면 받은 본문이 가린 것인지 원문인지 알 수 없어
	// Audit 줄에 바르게 적을 수 없다. 첫 값만 보면 false 뒤에 true 가 와도 가린 것으로 적어 버린다.
	if !validMaskPassthrough(resp.Header.Values("X-PII-Passthrough")) {
		return nil, nil, "", &maskError{reason: "masking service answered an X-PII-Passthrough that is not exactly one true or false"}
	}
	pii = map[string]string{}
	for _, k := range maskResponseHeaders {
		if v := resp.Header.Get(k); v != "" {
			pii[strings.ToLower(k)] = v
		}
	}
	// 이름 찾기의 상태는 기록에만 쓰므로 계약과 달라도 실패가 아니다
	if maskNames {
		switch v := resp.Header.Values("X-PII-Names"); {
		case len(v) == 1 && maskNamesStatus[v[0]]:
			names = v[0]
		case len(v) > 0:
			names = "unknown"
		case pii["x-pii-passthrough"] != "true":
			names = "missing" // 가린 본문에는 늘 있어야 한다. 원문을 통과시킨 본문에는 없는 것이 맞다
		}
	}
	return out, pii, names, nil
}

// validMaskPassthrough 는 마스킹 응답의 X-PII-Passthrough 값이 계약대로인지 본다. 없거나(가렸다), 정확히 한 번 온 true(원문 통과)
// 또는 false(가렸다)만 받는다. X-PII-Profile 처럼 대소문자까지 그대로 비교한다.
func validMaskPassthrough(values []string) bool {
	switch len(values) {
	case 0:
		return true
	case 1:
		return values[0] == "true" || values[0] == "false"
	}
	return false
}

// maskServiceErrorCode 는 마스킹 서비스 오류 본문({"error":"<코드>","message":"..."})에서 코드만 꺼낸다. 이름 꼴이 아니면 버린다.
func maskServiceErrorCode(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || !maskErrorCode.MatchString(e.Error) {
		return ""
	}
	return e.Error
}
