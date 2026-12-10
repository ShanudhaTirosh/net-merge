package engine

import (
	"context"
	"net"
	"strconv"
	"time"
)

// Internet reachability probes: a TCP connect to a well-known anycast IP, bound to the NIC.
var probeTargets = [2][]string{
	Fam4: {"1.1.1.1:443", "8.8.8.8:443"},
	Fam6: {"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"},
}

const (
	probeTimeout   = 2 * time.Second
	probeEveryUp   = 15 * time.Second
	probeEveryDown = 4 * time.Second
)

func probe(sl *Slot, f Family) bool {
	if sl.ip(f) == nil {
		return false
	}
	// The probe goes through the adapter's own egress: a direct adapter shows it has internet, a
	// tunnelled one shows the tunnel works end to end, which is what its flows need.
	eg := sl.Egress()
	timeout := probeTimeout
	if _, direct := eg.(DirectEgress); !direct {
		timeout = tunnelProbeTimeout
	}
	for _, t := range probeTargets[f] {
		host, portStr, err := net.SplitHostPort(t)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		c, err := eg.DialTCP(ctx, sl, f, host, port, DialOpts{Timeout: timeout})
		cancel()
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

type probeJob struct {
	sl *Slot
	f  Family
}

// RunProbes checks every adapter's internet access per address family: new ones immediately,
// healthy ones occasionally, dead ones more often so they rejoin quickly. A tether with no data
// or a captive-portal Wi-Fi therefore never receives flows, and a recovered link is used again
// within seconds. Runs until stop is closed (nil = forever).
func (s *Scheduler) RunProbes(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		for _, j := range s.probeDue() {
			go func() {
				defer j.sl.probing[j.f].Store(false)
				s.SetState(j.sl, j.f, probe(j.sl, j.f))
			}()
		}
	}
}

// probeDue returns the (slot, family) pairs that need a probe now and marks them in flight.
func (s *Scheduler) probeDue() []probeJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var due []probeJob
	for _, sl := range s.slots {
		if !sl.present {
			continue
		}
		for _, f := range []Family{Fam4, Fam6} {
			if sl.ip(f) == nil || sl.probing[f].Load() {
				continue
			}
			every := probeEveryUp
			switch sl.state[f] {
			case stateUnknown:
				every = 0
			case stateDown:
				every = probeEveryDown
			case stateUp:
				// A probe wakes a phone's mobile radio, which then stays on for seconds. So a
				// phone that is up is probed rarely, and not at all while traffic arrives over
				// it: that proves as much as a probe does. A timed-out connection brings the
				// probe forward (see Suspect).
				if sl.phone.Load() && !sl.suspect[f] && !sl.recheck[f] {
					every = probeEveryPhone
				}
			}
			if now.Sub(sl.lastProbe[f]) < every {
				continue
			}
			// Data arriving now, not just some time ago, stands in for the probe. The probe stays
			// due, so it runs once the data stops: a phone that lost its signal mid-transfer is
			// found within probeEveryUp, not probeEveryPhone after the last skipped probe. Probes
			// are still at least probeEveryPhone apart.
			if every == probeEveryPhone && now.Sub(sl.heard[f]) < probeEveryUp {
				continue
			}
			sl.probedSuspect[f] = sl.suspect[f] && !sl.recheck[f]
			sl.lastProbe[f], sl.suspect[f], sl.recheck[f] = now, false, false
			sl.probing[f].Store(true)
			due = append(due, probeJob{sl, f})
		}
	}
	return due
}
