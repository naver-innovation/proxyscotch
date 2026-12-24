//go:build !windows && !race

// race 검사는 걸리는 시간을 바꾸므로 빼고 돌린다. CPU 시간은 getrusage 로 잰다(Windows 에는 없다).

package libproxy

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// 가리는 규칙이 보는 조각. 되풀이하면 제곱 시간이 드는 입력을 사람이 떠올리는 대신 이것을 이어서 모두 만든다.
// 규칙이 새 글자나 낱말을 보게 되면 여기에 더한다.
var (
	maskFragments = []string{"/", "?", "&", ";", "#", "//", "@", ":", "=", "token=", "session=", "u@h", "%2F", `"`, "'", ",", " "}
	// 위의 조각과 두 개까지만 잇는다
	moreMaskFragments = []string{"a", "token", "page_token=", `\"`, "[", "{", "}", "<", "%", "%25", "%3Fcode%3D", "eyJ", "eyJaaaaaaaa.", "bearer ",
		"a=1", "token=a", "u:a", "Path=/", "HttpOnly", "Expires=", "Expires=Wed, 21 Oct 2099 07:28:00 GMT"}
)

// 길이 상한(maxMaskBytes)이 가리지 않도록 상한 안쪽의 함수를 직접 잰다.
var maskFuncs = map[string]func(string){
	"url":        func(s string) { maskText(s, true) },
	"text":       func(s string) { maskText(s, false) },
	"set-cookie": func(s string) { maskSetCookie(s) },
}

// combine 은 fragments 를 1~n 개 이은 글을 모두 만든다. 같은 글은 한 번만 넣는다.
func combine(fragments []string, n int) []string {
	seen := map[string]bool{}
	var all []string
	last := []string{""}
	for ; n > 0; n-- {
		var next []string
		for _, head := range last {
			for _, f := range fragments {
				if s := head + f; !seen[s] {
					seen[s] = true
					next = append(next, s)
				}
			}
		}
		all = append(all, next...)
		last = next
	}
	return all
}

func wallTime() time.Duration { return time.Since(testStart) }

var testStart = time.Now()

// cpuTime 은 이 프로세스가 쓴 CPU 시간이다. 다른 프로세스에 밀린 시간은 들지 않는다. 다른 goroutine 이 쉬고 있을 때만 쓴다.
func cpuTime() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// growth 는 unit 을 되풀이한 글의 길이를 size 에서 두 배로 늘렸을 때 걸리는 시간의 비다. 여러 번 재어 가장 짧은 시간끼리 견준다.
// 비가 limit 안이면 바로 끝낸다. 오래 걸리는 입력은 흔들림이 작으므로 세 번만 잰다.
// getrusage 의 눈금이 1us 라, 그만큼 짧은 것끼리의 비가 커 보이지 않게 2us 를 더한다.
func growth(f func(string), clock func() time.Duration, unit string, size, tries int, limit float64) float64 {
	long := strings.Repeat(unit, 2*size/len(unit))
	short := long[:len(long)/2/len(unit)*len(unit)]
	best := func(old time.Duration, s string) time.Duration {
		start := clock()
		f(s)
		if d := clock() - start; old == 0 || d < old {
			return d
		}
		return old
	}
	var a, b time.Duration
	ratio := 0.0
	for i := 0; i < tries; i++ {
		a, b = best(a, short), best(b, long)
		if ratio = float64(b) / float64(a+2*time.Microsecond); ratio <= limit || i >= 2 && b > 20*time.Millisecond {
			break
		}
	}
	return ratio
}

// 길이를 두 배로 늘리면 시간도 두 배쯤이어야 한다(제곱이면 네 배). 3배를 넘으면 실패다.
// 모든 짝을 나누어 짧게 재어 의심스러운 것을 고르고, 그것만 하나씩 CPU 시간으로 다시 잰다.
func TestMaskTimeIsLinear(t *testing.T) {
	// 앞의 시험이 남긴 것을 치우고, 재는 동안 쓰레기 수집이 덜 돌게 한다
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(400))
	type input struct {
		name, unit string
		size       int
	}
	var inputs []input
	for name := range maskFuncs {
		seen := map[string]bool{}
		add := func(units []string, size int) {
			for _, u := range units {
				if !seen[u] {
					seen[u] = true
					inputs = append(inputs, input{name, u, size})
				}
			}
		}
		// 조각이 적은 것은 길게 잰다. 작은 제곱은 길어야 드러난다
		add(combine(append(append([]string{}, maskFragments...), moreMaskFragments...), 2), 16<<10)
		add(combine(maskFragments, 3), 4<<10)
		add(combine(maskFragments, 4), 1<<10)
	}
	var suspects []input
	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := runtime.GOMAXPROCS(0)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < len(inputs); i += workers {
				in := inputs[i]
				if growth(maskFuncs[in.name], wallTime, in.unit, in.size, 8, 2.6) > 2.6 {
					mu.Lock()
					suspects = append(suspects, in)
					mu.Unlock()
				}
			}
		}(w)
	}
	wg.Wait()
	sort.Slice(suspects, func(i, j int) bool { return len(suspects[i].unit) < len(suspects[j].unit) }) // 짧은 입력부터 알린다
	var failed []string
	for _, in := range suspects {
		// 제곱이면 어느 길이에서나 3배를 넘는다. 쓰레기 수집이나 메모리 할당이 걸려 한 길이에서만 넘은 것은 제곱이 아니다
		g := 0.0
		for size := 8 << 10; size <= 32<<10; size *= 2 {
			if g = growth(maskFuncs[in.name], cpuTime, in.unit, size, 8, 3); g <= 3 {
				break
			}
		}
		if g > 3 {
			failed = append(failed, fmt.Sprintf("%s: %q repeated: twice the length took %.1f times the CPU time", in.name, in.unit, g))
			if len(failed) == 10 {
				break
			}
		}
	}
	t.Logf("%d inputs, %d measured again", len(inputs), len(suspects))
	if len(failed) > 0 {
		t.Error(strings.Join(failed, "\n"))
	}
}
