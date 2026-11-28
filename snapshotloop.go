package main

import (
	"context"
	"errors"
	"log"
	"time"
)

// vars for the tests.
var (
	snapshotFirstRetry = 5 * time.Second
	snapshotMaxRetry   = 2 * time.Minute
)

// snapshotLoop collects and sends a snapshot every snapshot_interval. A
// failed send is retried with exponential backoff until the next one is due,
// then dropped for the fresh one: only the latest snapshot is ever kept.
func (a *Agent) snapshotLoop(ctx context.Context, c *collector) {
	every := time.Duration(a.cfg.Central.SnapshotInterval)
	missing := false // the central app has no /snapshots: said once
	for {
		next := time.Now().Add(every)
		err := a.sendSnapshot(ctx, c.collect(a.cfg, time.Now()), next)
		if errors.Is(err, errNotFound) && !missing {
			// Still tried every interval: the central app may be updated meanwhile.
			log.Print("snapshot: the central app has no /snapshots (update laravel-scanner-guard)")
		}
		missing = errors.Is(err, errNotFound)
		if !sleep(ctx, time.Until(next)) {
			return
		}
	}
}

// sendSnapshot returns once s got through, can't (a 4xx, or a central app
// without /snapshots: errNotFound), or the next snapshot is due.
func (a *Agent) sendSnapshot(ctx context.Context, s Snapshot, deadline time.Time) error {
	wait := snapshotFirstRetry
	for {
		retry, err := a.central.Snapshot(ctx, s)
		switch {
		case err == nil, errors.Is(err, errNotFound):
			return err
		case !retry:
			log.Printf("snapshot: %v", err)
			return err
		}
		if time.Now().Add(wait).After(deadline) {
			log.Printf("snapshot: %v (giving up, the next one is due)", err)
			return err
		}
		log.Printf("snapshot: %v (retrying in %s)", err, wait)
		if !sleep(ctx, wait) {
			return ctx.Err()
		}
		wait = min(wait*2, snapshotMaxRetry)
	}
}
