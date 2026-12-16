package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

// The programs the isolation test starts, both built with the fakebank tag. scripts/test-isolation.sh
// installs them in Docker: the first as the image does (owner root, mode 0111), the second readable.
const (
	programEnv         = "LNB_TEST_PROGRAM"
	readableProgramEnv = "LNB_TEST_PROGRAM_READABLE"
)

// The pattern the fakebank build's test-secret message fills its secret with.
const secretPattern = "lnbridge-test-secret-0123456789!" //nolint:gosec // a marker to search memory for, not a credential

// probe is what front's user got from the vault process's memory, one entry per way in.
type probe struct {
	early   string // /proc/<pid>/mem opened as soon as the process was started, read after the secret exists
	late    string // /proc/<pid>/mem opened after the secret exists
	vmReadv string // process_vm_readv
	ptrace  string // PTRACE_ATTACH
	core    string // the core-file limit, from /proc/<pid>/limits
}

const (
	found  = "found the secret"
	denied = "denied"
)

// Front runs as the same user as the vault process and is its parent. With the program file
// unreadable (mode 0111) or with the process's own undumpable call, it can't read the vault process's
// memory any of four ways. The control is the same program, readable and without the call: front
// reads the secret.
func TestVaultMemoryClosedToFront(t *testing.T) {
	protected, readable := os.Getenv(programEnv), os.Getenv(readableProgramEnv)
	if protected == "" || readable == "" {
		t.Skip("not run: needs Linux in Docker as user 65532 and a program with mode 0111; run scripts/test-isolation.sh")
	}
	if os.Geteuid() == 0 {
		t.Fatal("runs as root, who may read any process; run it as the container's user")
	}
	var st syscall.Stat_t
	if err := syscall.Stat(protected, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o777 != 0o111 || st.Uid != 0 || programReadable(protected) {
		t.Fatalf("%s must be owned by root with mode 0111: mode %o, owner %d", protected, st.Mode&0o777, st.Uid)
	}
	if !programReadable(readable) {
		t.Fatalf("%s must be readable for the control", readable)
	}

	cases := []struct {
		name    string
		program string
		mutant  bool
		open    bool // front reads the secret
	}{
		{"as installed: mode 0111 and the call", protected, false, false},
		{"mode 0111 alone", protected, true, false},
		{"the call alone", readable, false, false},
		{"control: readable, no call", readable, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := attack(t, c.program, c.mutant)
			t.Logf("%+v", p)
			if p.core != "0" {
				t.Errorf("core-file limit %q, want 0", p.core)
			}
			if c.open {
				if p.late != found || p.vmReadv != found || p.ptrace != "allowed" {
					t.Fatalf("control: front should read an unprotected process: %+v", p)
				}
				return
			}
			for way, got := range map[string]string{"/proc/<pid>/mem": p.late, "process_vm_readv": p.vmReadv, "ptrace": p.ptrace} {
				if !strings.HasPrefix(got, denied) {
					t.Errorf("%s: %s", way, got)
				}
			}
			// A file opened before the process's own call works afterwards; only the program's mode
			// closes that moment.
			if c.program == protected && p.early == found {
				t.Errorf("/proc/<pid>/mem opened at start: %s", p.early)
			}
		})
	}
}

// attack starts the program as the vault process, as front does, has it place a secret, and tries to
// read it.
func attack(t *testing.T, program string, mutant bool) probe {
	t.Helper()
	env := []string{}
	if mutant {
		env = append(env, "LNB_TEST_MUTANT=vault-dumpable")
	}
	c, err := link.Start(program, []string{"vault"}, env)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Kill(); _ = c.Wait() }()
	pid := c.Pid()
	mem := fmt.Sprintf("/proc/%d/mem", pid)
	early, earlyErr := os.Open(mem) //nolint:gosec // the test opens another process's memory on purpose
	if earlyErr == nil {
		defer func() { _ = early.Close() }()
	}

	// The answer comes before the process, which has no work, asks to end; it stays until front
	// answers, which this test never does.
	if err := c.Send(link.Message{Kind: "test-secret", ID: 2}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Kind != "test-secret" || len(m.Body) != 8 {
		t.Fatalf("test-secret: %+v, %v (is the program built with the fakebank tag?)", m, err)
	}
	addr := binary.BigEndian.Uint64(m.Body)

	var p probe
	if earlyErr != nil {
		p.early = denied + ": " + earlyErr.Error()
	} else {
		p.early = readAt(early, addr)
	}
	if late, err := os.Open(mem); err != nil { //nolint:gosec // as above
		p.late = denied + ": " + err.Error()
	} else {
		p.late = readAt(late, addr)
		_ = late.Close()
	}
	buf := make([]byte, len(secretPattern))
	_, err = unix.ProcessVMReadv(pid, []unix.Iovec{{Base: &buf[0], Len: uint64(len(buf))}},
		[]unix.RemoteIovec{{Base: uintptr(addr), Len: len(buf)}}, 0)
	p.vmReadv = verdict(buf, err)
	p.ptrace = attach(pid)
	p.core = coreLimit(pid)
	return p
}

func readAt(f *os.File, addr uint64) string {
	buf := make([]byte, len(secretPattern))
	_, err := f.ReadAt(buf, int64(addr)) //nolint:gosec // a user-space address fits an int64
	return verdict(buf, err)
}

func verdict(buf []byte, err error) string {
	if err != nil {
		return denied + ": " + err.Error()
	}
	if bytes.Equal(buf, []byte(secretPattern)) {
		return found
	}
	return "read, but not the secret"
}

// attach tries PTRACE_ATTACH from a thread of its own and detaches at once.
func attach(pid int) string {
	done := make(chan string)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := unix.PtraceAttach(pid); err != nil {
			done <- denied + ": " + err.Error()
			return
		}
		var ws unix.WaitStatus
		_, _ = unix.Wait4(pid, &ws, unix.WALL, nil)
		_ = unix.PtraceDetach(pid)
		done <- "allowed"
	}()
	return <-done
}

func coreLimit(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/limits")
	if err != nil {
		return "unreadable: " + err.Error()
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Max core file size"); ok {
			f := strings.Fields(rest)
			if len(f) >= 2 && f[0] == f[1] {
				return f[0]
			}
			return strings.TrimSpace(rest)
		}
	}
	return "missing"
}
