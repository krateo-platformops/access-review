package logging

import (
	"context"
	"fmt"
	"sync/atomic"

	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// delivery counts the records of the pipeline: written to it, accepted by the endpoint, and given up on by the exporter.
type delivery struct{ written, accepted, lost atomic.Int64 }

// Unsent is the error of a shutdown that left records behind: written, not accepted by the endpoint, and not reported
// as lost before the shutdown began.
type Unsent struct {
	Records int64
	Err     error // why the shutdown ended, when it says
}

func (u *Unsent) Error() string {
	return fmt.Sprintf("%d audit records were not accepted by the OTLP endpoint before the controller ended", u.Records)
}
func (u *Unsent) Unwrap() error { return u.Err }

// shutdown wraps the provider's shutdown: it says how many records are left when it ends.
func (d *delivery) shutdown(end func(context.Context) error) ShutdownFunc {
	return func(ctx context.Context) error {
		lostBefore := d.lost.Load()
		err := end(ctx)
		if n := d.written.Load() - d.accepted.Load() - lostBefore; n > 0 {
			return &Unsent{Records: n, Err: err}
		}
		return err
	}
}

// countingProcessor counts every record written to the pipeline, before the batch processor queues it.
type countingProcessor struct{ d *delivery }

func (countingProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (p countingProcessor) OnEmit(context.Context, *sdklog.Record) error {
	p.d.written.Add(1)
	return nil
}
func (countingProcessor) Shutdown(context.Context) error   { return nil }
func (countingProcessor) ForceFlush(context.Context) error { return nil }
