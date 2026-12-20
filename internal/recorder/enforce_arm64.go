//go:build linux && arm64

package recorder

import (
	"context"
	"errors"
)

// MaybeStage2 has no helper to run: enforcement is implemented on amd64.
func MaybeStage2() {}

func Enforce(_ context.Context, _ Options) (*Trace, error) {
	return nil, errors.New("runtime enforcement is implemented on amd64")
}

func injectAttacks(_ int, _ syscallInfo) ([]string, error) {
	return nil, errors.New("test attack injection is implemented on amd64")
}
