//go:build linux && arm64

package recorder

import "errors"

func installRuntime(_ int, _ syscallInfo, _, _ []int, _ bool) error {
	return errors.New("ptrace runtime installation is currently supported on amd64")
}

func denySyscall(_ int) error {
	return errors.New("ptrace runtime installation is currently supported on amd64")
}

func installLandlock(_ int, _ syscallInfo, _ []landlockRule, _ uint64) error {
	return errors.New("ptrace runtime installation is currently supported on amd64")
}

func injectAttacks(_ int, _ syscallInfo) ([]string, error) {
	return nil, errors.New("ptrace runtime installation is currently supported on amd64")
}
