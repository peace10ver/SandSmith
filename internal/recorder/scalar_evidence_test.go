//go:build linux && (amd64 || arm64)

package recorder

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRecordScalarEvidence(t *testing.T) {
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("C compiler unavailable")
	}
	dir := t.TempDir()
	source, binary := filepath.Join(dir, "scalar.c"), filepath.Join(dir, "scalar")
	code := `#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    syscall(SYS_getpid);
    void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    if (mprotect(p, 4096, PROT_READ) != 0) return 2;
    syscall(SYS_mprotect, (void *)1, 4096, PROT_EXEC);
    munmap(p, 4096);
    return 0;
}`
	if err := os.WriteFile(source, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("cc", "-O0", "-o", binary, source).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, output)
	}
	trace := recordTest(t, Options{Command: []string{binary}, TransitionSyscall: "getpid", ScalarEvidence: true})
	var success, failure bool
	for _, observation := range trace.ScalarObservations {
		if observation.Phase != "runtime" || observation.SyscallName != "mprotect" || len(observation.Arguments) != 1 {
			continue
		}
		arg := observation.Arguments[0]
		success = success || (observation.Success && arg.Index == 2 && arg.Value == unix.PROT_READ)
		failure = failure || (!observation.Success && observation.Errno == int64(unix.EINVAL) && arg.Index == 2 && arg.Value == unix.PROT_EXEC)
	}
	if !success || !failure {
		t.Fatalf("missing successful/failed guarded syscall observation: %+v", trace.ScalarObservations)
	}
	raw, err := trace.Raw()
	if err != nil {
		t.Fatal(err)
	}
	explained, err := ExplainRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(explained.ScalarObservations) != len(trace.ScalarObservations) {
		t.Fatal("explain lost scalar observations")
	}
}
