package app

import "time"

const readmodelBackfillPacerEntries = 256

// A single global timestamp continually picked the first tenant in a short
// organization page. Pace each tenant independently, on the coordinator only.
type readmodelBackfillPacer struct {
	recent map[string]time.Time
}

func (p *readmodelBackfillPacer) allow(org string, now time.Time) bool {
	if last, exists := p.recent[org]; exists && now.Before(last.Add(time.Second)) {
		return false
	}
	if p.recent == nil {
		p.recent = make(map[string]time.Time)
	}
	if len(p.recent) >= readmodelBackfillPacerEntries {
		for key, last := range p.recent {
			if !now.Before(last.Add(time.Second)) {
				delete(p.recent, key)
			}
		}
	}
	if len(p.recent) < readmodelBackfillPacerEntries {
		p.recent[org] = now
	}
	// Saturation never starves another tenant or grows memory. Unremembered
	// calls remain serialized by the one coordinator and its bounded SQL pool.
	return true
}
