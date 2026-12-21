package recorder

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// FilePaths are directories a program used: Write holds directories it
// created, wrote or removed files in (any phase), Read holds directories it
// read files from while serving. The launcher turns them into Landlock rules.
// Exec holds programs that processes not serving executed once serving had
// begun (RabbitMQ's disk monitor runs df); the exec lock lets them run.
type FilePaths struct {
	Write []string `json:"write"`
	Read  []string `json:"read"`
	Exec  []string `json:"exec,omitempty"`
	// WriteCode are the Write directories the program ran or mapped code from
	// (a JVM extracting a native library into /tmp). The launcher refuses to run
	// or map code from any other Write directory, in every phase: code planted
	// there while serving would otherwise load at the next start, before the
	// runtime layer exists (PostgreSQL's shared_preload_libraries).
	WriteCode []string `json:"write_code,omitempty"`
	// InitRead holds where processes read while not serving (initialization,
	// and a master or helper after serving began). Once serving begins, the
	// launcher confines processes still initializing to InitRead, Read and
	// Write: a reload rereads the same configuration, but a hijacked master
	// or a helper shell cannot read files the program never read.
	InitRead []string `json:"init_read,omitempty"`
	// cwds are working directories of serving processes, loaded the files read
	// while initializing and code the programs run or mapped executable; finish
	// decides which cwds become writable and which Write directories hold code.
	cwds   []string
	loaded map[string]bool
	code   map[string]bool
}

func under(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/") || dir == "/"
}

func anyUnder(files map[string]bool, dir string) bool {
	for file := range files {
		if under(file, dir) {
			return true
		}
	}
	return false
}

func (paths *FilePaths) finish() {
	// A serving process's working directory is writable unless the program
	// loaded code or configuration from under it while initializing (WORKDIR
	// /app with app.py): a worker that can rewrite its own code runs it
	// unconfined in the next worker it forks or the next restart.
	for _, dir := range paths.cwds {
		if !anyUnder(paths.loaded, dir) {
			paths.Write = insertSortedString(paths.Write, dir)
		}
	}
	for _, dir := range paths.Write {
		if anyUnder(paths.code, dir) {
			paths.WriteCode = insertSortedString(paths.WriteCode, dir)
		}
	}
}

// Planted reports whether running or mapping path as code would load it from
// a writable directory that held no code in training.
func (paths *FilePaths) Planted(path string) bool {
	inside := func(dirs []string) bool {
		for _, dir := range dirs {
			if under(path, dir) {
				return true
			}
		}
		return false
	}
	return inside(paths.Write) && !inside(paths.WriteCode)
}

// codeTarget names the file an execve, execveat or executable file mmap would
// load ("" for anything else), symlinks resolved as the kernel would.
// shortcut: execve's path is read from the caller's memory and could change
// before the kernel reads it; the callers here are initializing programs
// loading files an attacker planted, not running attacker code. mprotect of a
// file mapping to PROT_EXEC is not judged.
func codeTarget(pid int, number int, args [6]uint64) string {
	var path string
	switch {
	case number == unix.SYS_MMAP && args[2]&unix.PROT_EXEC != 0 && args[3]&unix.MAP_ANONYMOUS == 0 && int32(args[4]) >= 0:
		path, _ = os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, int32(args[4])))
	case number == unix.SYS_EXECVE:
		path = tracePath(pid, args, -1, 0)
	case number == unix.SYS_EXECVEAT:
		path = tracePath(pid, args, 0, 1)
		if args[4]&unix.AT_EMPTY_PATH != 0 && readString(pid, args[1]) == "" {
			path, _ = os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, int32(args[0])))
		}
	}
	if path == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// recordCode files a program an initializing process runs or a file mapped
// executable, in any phase.
func recordCode(paths *FilePaths, pid int, name string, args [6]uint64) {
	path := codeTarget(pid, int(map[string]uint64{"mmap": unix.SYS_MMAP, "execve": unix.SYS_EXECVE, "execveat": unix.SYS_EXECVEAT}[name]), args)
	if info, err := os.Stat(path); path != "" && err == nil && info.Mode().IsRegular() {
		paths.loadCode(path)
	}
}

func (paths *FilePaths) loadCode(path string) {
	paths.load(path)
	if paths.code == nil {
		paths.code = map[string]bool{}
	}
	paths.code[path] = true
}

// LandlockPathCalls join the runtime allowlist when Landlock confines paths:
// seccomp cannot judge a path, Landlock can.
var LandlockPathCalls = []string{"open", "openat", "creat", "mkdir", "mkdirat", "unlink", "unlinkat", "rmdir",
	"rename", "renameat", "renameat2", "truncate", "ftruncate", "chdir", "close",
	"landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"}

type landlockRule struct {
	path   string
	access uint64
}

const (
	landlockRead  = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	landlockWrite = ^uint64(0) // everything the ruleset handles
)

// landlockHandled returns the filesystem rights this kernel's Landlock can restrict.
func landlockHandled() (uint64, error) {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, fmt.Errorf("kernel lacks Landlock: %w", errno)
	}
	handled := uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SYM<<1 - 1) // ABI 1
	for version, right := range map[uintptr]uint64{2: unix.LANDLOCK_ACCESS_FS_REFER, 3: unix.LANDLOCK_ACCESS_FS_TRUNCATE, 5: unix.LANDLOCK_ACCESS_FS_IOCTL_DEV} {
		if abi >= version {
			handled |= right
		}
	}
	return handled, nil
}

// landlockFileRights are the only rights Landlock accepts on a non-directory.
const landlockFileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
	unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV

func landlockRules(paths *FilePaths) []landlockRule {
	rules := []landlockRule{}
	for _, path := range paths.Write {
		rules = append(rules, landlockRule{path, landlockWrite})
	}
	for _, path := range paths.Read {
		rules = append(rules, landlockRule{path, landlockRead})
	}
	return rules
}

// ruleAccess fits a rule's rights to what the opened path is at injection
// time: directories keep theirs, files and devices get file rights, anything
// else (a pipe behind /dev/stderr) gets none and is skipped, which only
// narrows access. Data directories may not exist until the program creates them.
func ruleAccess(pid int, fd uint64, access uint64) uint64 {
	info, err := os.Stat(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	switch {
	case err != nil:
		return 0
	case info.IsDir():
		return access
	case info.Mode().IsRegular() || info.Mode()&os.ModeDevice != 0:
		return access & landlockFileRights
	}
	return 0
}

// pathOperations maps a path syscall to the argument positions of its
// directory fd (-1 for none) and path, and whether it always modifies.
var pathOperations = map[string]struct {
	dirfd, path int
	write       bool
}{
	"open": {-1, 0, false}, "openat": {0, 1, false}, "creat": {-1, 0, true},
	"mkdir": {-1, 0, true}, "mkdirat": {0, 1, true}, "unlink": {-1, 0, true}, "unlinkat": {0, 1, true},
	"rmdir": {-1, 0, true}, "rename": {-1, 0, true}, "renameat": {0, 1, true}, "renameat2": {0, 1, true},
	"truncate": {-1, 0, true}, "mknod": {-1, 0, true}, "mknodat": {0, 1, true},
	"link": {-1, 1, true}, "linkat": {2, 3, true}, "symlink": {-1, 1, true}, "symlinkat": {1, 2, true},
}

// recordPath files the directory a path syscall touches into paths.
// shortcut: rename/link record only one of their two paths, the destination
// directory of a cross-directory rename may be missing; record both when a
// trace shows a denial there.
func recordPath(paths *FilePaths, pid, tgid int, name string, args [6]uint64, runtime bool) {
	op, ok := pathOperations[name]
	if !ok {
		return
	}
	write := op.write
	if name == "open" || name == "openat" {
		flags := args[op.path+1]
		write = flags&(unix.O_WRONLY|unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC) != 0
	}
	path := tracePath(pid, args, op.dirfd, op.path)
	if path == "" {
		return
	}
	if !write && !runtime { // init reads (libraries, configuration) are not needed while serving
		// a missing file is no loaded code: redis looks for dump.rdb in its working directory
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			paths.load(path)
		}
		if dir, ok := initReadDir(path); ok {
			paths.InitRead = insertSortedString(paths.InitRead, dir)
		}
		return
	}
	for _, own := range []int{tgid, pid} { // the rule is opened inside the tracee, where /proc/self is itself
		if prefix := fmt.Sprintf("/proc/%d/", own); strings.HasPrefix(path, prefix) {
			path = "/proc/self/" + strings.TrimPrefix(path, prefix)
		}
	}
	dir, ok := ruleDir(path, write)
	if !ok {
		return
	}
	if write {
		paths.Write = insertSortedString(paths.Write, dir)
	} else {
		paths.Read = insertSortedString(paths.Read, dir)
	}
}

// initReadDir is where an initialization read is granted. /proc as a whole:
// a rule on /proc/self would cover only the process that opened it, not the
// helpers it forks later, and every process in the container is the
// program's. /sys files one by one, never their directories.
func initReadDir(path string) (string, bool) {
	switch {
	case path == "/proc" || strings.HasPrefix(path, "/proc/"):
		return "/proc", true
	case strings.HasPrefix(path, "/sys/"):
		return path, true
	}
	return ruleDir(path, false)
}

// recordExec files the program an execve or execveat runs.
func recordExec(paths *FilePaths, pid int, name string, args [6]uint64) {
	dirfd, index := -1, 0
	if name == "execveat" {
		dirfd, index = 0, 1
	}
	path := tracePath(pid, args, dirfd, index)
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() { // not a failed PATH lookup
		paths.Exec = insertSortedString(paths.Exec, path)
	}
}

func (paths *FilePaths) load(path string) {
	if paths.loaded == nil {
		paths.loaded = map[string]bool{}
	}
	paths.loaded[path] = true
}

// tracePath reads a path argument and makes it absolute; "" if unreadable.
func tracePath(pid int, args [6]uint64, dirfd, index int) string {
	path := readString(pid, args[index])
	if path == "" {
		return ""
	}
	if !filepath.IsAbs(path) {
		base := fmt.Sprintf("/proc/%d/cwd", pid)
		if dirfd >= 0 && int32(args[dirfd]) != unix.AT_FDCWD {
			base = fmt.Sprintf("/proc/%d/fd/%d", pid, int32(args[dirfd]))
		}
		resolved, err := os.Readlink(base)
		if err != nil {
			return ""
		}
		path = filepath.Join(resolved, path)
	}
	return filepath.Clean(path)
}

// ruleDir is the path a Landlock rule grants for one access: usually the
// parent directory, so content files that training did not touch still work.
func ruleDir(path string, write bool) (string, bool) {
	dir := filepath.Dir(path)
	switch {
	case strings.HasPrefix(path, "/dev/shm/") || strings.HasPrefix(path, "/dev/mqueue/"):
		// tmpfs directories with per-run names (PostgreSQL.<random>): keep the directory
	case strings.HasPrefix(path, "/dev/"):
		dir = path // a device node, not the whole /dev
	case dir == "/etc" && !write:
		dir = path // a file read while serving (localtime, resolv.conf), not passwd and the rest of /etc
	case strings.HasPrefix(path, "/proc/self/") && !write:
		// own process state (cgroup, maps, stat); never writable: /proc/self/mem would bypass W^X
	case dir == "/" || strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/sys/"):
		return "", false // too broad, another process, or kernel state
	}
	return dir, true
}

// readString reads a NUL-terminated string from tracee memory. Chunks stop at
// page boundaries: argv strings end just below the top of the stack mapping.
func readString(pid int, address uint64) string {
	var out []byte
	chunk := make([]byte, 256)
	for len(out) < 4096 {
		at := address + uint64(len(out))
		chunk = chunk[:min(256, 4096-at%4096)]
		n, err := readMemory(pid, at, chunk) // no ptrace stop needed: the supervisor reads too
		if err != nil || n == 0 {
			return ""
		}
		if end := strings.IndexByte(string(chunk[:n]), 0); end >= 0 {
			return string(append(out, chunk[:end]...))
		}
		out = append(out, chunk[:n]...)
	}
	return ""
}

// recordWorkingDir files a serving process's working directory as writable:
// servers resolve relative data paths there (redis --dir), often only on a
// rare path such as BGSAVE that training did not reach.
func recordWorkingDir(paths *FilePaths, pid int) {
	dir, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil || dir == "/" || strings.HasPrefix(dir, "/proc") || strings.HasPrefix(dir, "/sys") || strings.HasPrefix(dir, "/dev") {
		return
	}
	paths.cwds = insertSortedString(paths.cwds, filepath.Clean(dir))
}
