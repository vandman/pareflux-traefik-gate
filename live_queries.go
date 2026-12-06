// SPDX-License-Identifier: Apache-2.0
// FR: Borne les consultations live et partage leurs résultats sans détacher les annulations.
// EN: Bounds live lookups and shares results without detaching cancellation.
// Called by: ServeHTTP; Calls: contextual LAPI lookup and engine registry.
package pareflux_traefik_gate

import (
	"context"
	"errors"
	"net/http"
)

const maxLiveQueries = 64

var errLiveCapacity = errors.New("live decision lookup capacity exceeded")

// liveQuery publishes one result through a closed channel to concurrent visitors.
// FR: Le canal assure la visibilité du résultat sans verrou pendant le réseau.
// EN: The channel publishes the result without holding a lock during network calls.
// Called by: liveDecision; Calls: none.
type liveQuery struct {
	done          chan struct{}
	value         string
	err           error
	ownerCanceled bool
}

// rejectSecurityRedirect prevents credentials and inspection from crossing endpoints.
// FR: Une réponse 3xx reste une erreur du service de sécurité configuré.
// EN: A 3xx response remains an error from the configured security service.
// Called by: New HTTP clients; Calls: net/http redirect policy.
func rejectSecurityRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// liveDecision shares in-flight lookups per IP and bounds distinct active queries.
// FR: Chaque attente respecte le visiteur ; après annulation du propriétaire, les autres réessaient.
// EN: Each waiter follows its visitor; remaining callers retry after owner cancellation.
// Called by: ServeHTTP; Calls: queryLiveDecision, engine mutex, cancellation.
func liveDecision(ctx context.Context, b *Bouncer, ip string) (string, error) {
	if b.engine == nil {
		return queryLiveDecision(ctx, b, ip)
	}
	e := b.engine
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		e.liveMutex.Lock()
		if current := e.liveQueries[ip]; current != nil {
			e.liveMutex.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-current.done:
			}
			if current.ownerCanceled && ctx.Err() == nil && e.ctx.Err() == nil {
				continue
			}
			return current.value, current.err
		}
		if len(e.liveQueries) >= maxLiveQueries {
			e.liveMutex.Unlock()
			return "", errLiveCapacity
		}
		if e.liveQueries == nil {
			e.liveQueries = make(map[string]*liveQuery)
		}
		current := &liveQuery{done: make(chan struct{})}
		e.liveQueries[ip] = current
		e.liveMutex.Unlock()
		current.value, current.err = queryLiveDecision(ctx, b, ip)
		current.ownerCanceled = ctx.Err() != nil
		e.liveMutex.Lock()
		delete(e.liveQueries, ip)
		close(current.done)
		e.liveMutex.Unlock()
		return current.value, current.err
	}
}
