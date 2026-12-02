package fetch

import (
	"context"
	"errors"
	"fmt"
)

// ErrStopped reports a fetch that Config.BeforeContact or Config.BeforeCommit stopped. Nothing
// after the refusing hook reached the bank or the database's fetched rows.
var ErrStopped = errors.New("fetch: stopped by its guard")

// guard runs a hook. A refusal marks the run stopped, so PhoneFetch visits no further connection.
func (s *Service) guard(ctx context.Context, hook func(context.Context) error) error {
	if hook == nil {
		return nil
	}
	if err := hook(ctx); err != nil {
		s.stopped = true
		return fmt.Errorf("%w: %w", ErrStopped, err)
	}
	return nil
}
