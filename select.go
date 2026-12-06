package main

import (
	"errors"
	"math/rand/v2"
	"slices"
	"sort"
	"sync"
	"time"
)

// Candidate is an active relay inside the radius.
type Candidate struct {
	Relay      Relay
	DistanceKM float64
	LatencyMS  int // -1 when not measured
}

// Exclusions lists what selection should avoid for this pick.
type Exclusions struct {
	Current   string               // hostname of the relay in use
	Failed    map[string]time.Time // hostname -> time of failure
	RecentIPs []string             // last exit IPs used
}

type SelectOpts struct {
	Prefer       string // "random" or "latency"
	MaxLatencyMS int    // 0 = no limit
	Ping         func(ip string) (int, error)
	Rand         *rand.Rand
	Now          time.Time
}

const FailCooldown = 10 * time.Minute

var (
	ErrNoCandidates = errors.New("no exit node inside the radius")
	ErrLatency      = errors.New("no exit node meets the latency limit")
)

// InRadius returns active relays within radiusKM of center, nearest first.
func InRadius(relays []Relay, center Point, radiusKM float64) []Candidate {
	var out []Candidate
	for _, r := range relays {
		if !r.Active {
			continue
		}
		if d := Haversine(center, r.Point); d <= radiusKM {
			out = append(out, Candidate{Relay: r, DistanceKM: d, LatencyMS: -1})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].DistanceKM < out[j].DistanceKM })
	return out
}

// Nearest returns the closest active relay regardless of radius, used to
// explain an empty radius instead of silently widening it.
func Nearest(relays []Relay, center Point) (Candidate, bool) {
	all := InRadius(relays, center, MaxRadiusKM)
	if len(all) == 0 {
		return Candidate{}, false
	}
	return all[0], true
}

// Choose picks one candidate at random within the user's constraints and
// returns user-facing notes about any relaxed exclusion.
func Choose(cands []Candidate, ex Exclusions, o SelectOpts) (Candidate, []string, error) {
	if len(cands) == 0 {
		return Candidate{}, nil, ErrNoCandidates
	}
	if o.Rand == nil {
		o.Rand = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	recentFailed := func(c Candidate) bool {
		t, ok := ex.Failed[c.Relay.Hostname]
		return ok && o.Now.Sub(t) < FailCooldown
	}
	filter := func(skipRecentIP, skipFailed bool) []Candidate {
		var pool []Candidate
		for _, c := range cands {
			if c.Relay.Hostname == ex.Current ||
				(skipRecentIP && slices.Contains(ex.RecentIPs, c.Relay.IPv4)) ||
				(skipFailed && recentFailed(c)) {
				continue
			}
			pool = append(pool, c)
		}
		return pool
	}
	var notes []string
	pool := filter(true, true)
	if len(pool) == 0 {
		if pool = filter(false, true); len(pool) > 0 {
			notes = append(notes, "every other node was used recently; reusing a recent exit IP")
		}
	}
	if len(pool) == 0 {
		if pool = filter(false, false); len(pool) > 0 {
			notes = append(notes, "every other node failed recently; retrying one of them")
		}
	}
	if len(pool) == 0 {
		for _, c := range cands {
			if c.Relay.Hostname == ex.Current {
				pool = []Candidate{c}
			}
		}
		notes = append(notes, "only one exit node in radius; the IP cannot change")
	}

	switch {
	case o.Prefer == "latency" && o.Ping != nil:
		measured := pingAll(pool, o.Ping)
		if len(measured) == 0 {
			// Nothing answered (e.g. pings travel through a dead relay during
			// failover): unknown latency is not "above the limit".
			return pool[o.Rand.IntN(len(pool))], append(notes, "latency could not be measured; picked at random"), nil
		}
		if o.MaxLatencyMS > 0 {
			measured = slices.DeleteFunc(measured, func(c Candidate) bool { return c.LatencyMS > o.MaxLatencyMS })
		}
		if len(measured) == 0 {
			return Candidate{}, notes, ErrLatency
		}
		sort.SliceStable(measured, func(i, j int) bool { return measured[i].LatencyMS < measured[j].LatencyMS })
		top := measured[:min(3, len(measured))]
		return top[o.Rand.IntN(len(top))], notes, nil
	case o.MaxLatencyMS > 0 && o.Ping != nil:
		answered := false
		for _, i := range o.Rand.Perm(len(pool)) {
			c := pool[i]
			ms, err := o.Ping(c.Relay.IPv4)
			if err != nil {
				continue
			}
			answered = true
			if ms <= o.MaxLatencyMS {
				c.LatencyMS = ms
				return c, notes, nil
			}
		}
		if !answered {
			return pool[o.Rand.IntN(len(pool))], append(notes, "latency could not be measured; picked at random"), nil
		}
		return Candidate{}, notes, ErrLatency
	default:
		return pool[o.Rand.IntN(len(pool))], notes, nil
	}
}

// pingAll measures every candidate (16 at a time) and drops unreachable ones.
func pingAll(pool []Candidate, ping func(string) (int, error)) []Candidate {
	out := make([]Candidate, len(pool))
	ok := make([]bool, len(pool))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, c := range pool {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ms, err := ping(c.Relay.IPv4); err == nil {
				c.LatencyMS = ms
				out[i], ok[i] = c, true
			}
		}()
	}
	wg.Wait()
	var res []Candidate
	for i := range out {
		if ok[i] {
			res = append(res, out[i])
		}
	}
	return res
}
