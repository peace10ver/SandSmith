//go:build linux && arm64

package recorder

import "errors"

func installRuntime(_ int, _ syscallInfo, _ []int, _ bool) error {
	return errors.New("ptrace runtime installation is currently supported on amd64")
}

func denySyscall(_ int) error {
	return errors.New("ptrace runtime installation is currently supported on amd64")
}
