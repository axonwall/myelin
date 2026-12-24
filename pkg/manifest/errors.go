package manifest

import "fmt"

const (
	// APIVersion is the canonical Myelin schema version.
	APIVersion = "myelin.axonwall.io/v1alpha1"

	// Stable CLI exit codes defined in SPEC.md and specs/001..003.
	ExitOK           = 0
	ExitRuntimeError = 1
	ExitValidation   = 2
	ExitSafetyRefuse = 3
	ExitVerifyError  = 4
	ExitColdBootReq  = 5
)

// ExitError attaches a stable Myelin exit code to an error.
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

// NewExitError constructs an ExitError with formatted message.
func NewExitError(code int, format string, args ...any) error {
	return &ExitError{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// ExitCode extracts the exit code from an error, defaulting to ExitRuntimeError.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	if ee, ok := err.(*ExitError); ok {
		return ee.Code
	}
	return ExitRuntimeError
}
