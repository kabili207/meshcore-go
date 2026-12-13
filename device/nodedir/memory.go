package nodedir

import (
	"bytes"
	"sync"
	"time"

	"github.com/kabili207/meshcore-go/core"
)

// Memory is an in-memory Store. It hands out copies, so callers can't change
// stored nodes behind its back.
type Memory struct {
	mu    sync.RWMutex
	nodes map[core.MeshCoreID]*Node
	max   int
}

// NewMemory returns an empty Memory store. With max above zero, saving a new
// node into a full store first drops the node heard longest ago.
func NewMemory(max int) *Memory {
	return &Memory{nodes: make(map[core.MeshCoreID]*Node), max: max}
}

func (m *Memory) SaveNode(n *Node) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[n.ID]; !ok && m.max > 0 && len(m.nodes) >= m.max {
		var oldest *Node
		for _, c := range m.nodes {
			if oldest == nil || c.LastHeard.Before(oldest.LastHeard) {
				oldest = c
			}
		}
		delete(m.nodes, oldest.ID)
	}
	m.nodes[n.ID] = clone(n)
	return nil
}

func (m *Memory) GetNode(id core.MeshCoreID) (*Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if n, ok := m.nodes[id]; ok {
		return clone(n), nil
	}
	return nil, nil
}

func (m *Memory) GetNodeByName(name string) (*Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *Node
	for _, n := range m.nodes {
		if n.Name == name && (best == nil || better(n, best)) {
			best = n
		}
	}
	if best == nil {
		return nil, nil
	}
	return clone(best), nil
}

func (m *Memory) PruneNodes(cutoff time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pruned := 0
	for id, n := range m.nodes {
		if n.LastHeard.Before(cutoff) {
			delete(m.nodes, id)
			pruned++
		}
	}
	return pruned, nil
}

func (m *Memory) CountNodes() (int, error) { return m.Len(), nil }

// Len returns the number of nodes held.
func (m *Memory) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.nodes)
}

func clone(n *Node) *Node {
	c := *n
	c.Advert = bytes.Clone(n.Advert)
	if n.Lat != nil {
		lat, lon := *n.Lat, *n.Lon
		c.Lat, c.Lon = &lat, &lon
	}
	return &c
}
