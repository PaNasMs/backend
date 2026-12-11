package management

import (
	"context"
	"encoding/json"
)

// The helper runs in the host mount namespace and reports progress over the control pipe.
func nativeRun(ctx context.Context, mode, user string, body any) (json.RawMessage, error) {
	return runHelper(ctx, mode, user, body, []string{"/usr/lib/panasms/panasms-system-helper"})
}
