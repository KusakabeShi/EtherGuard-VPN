package path

import (
	"fmt"
	"sync"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// IG holds the next hop table and the clock of a node.
type IG struct {
	lock    sync.RWMutex
	nhTable mtypes.NextHopTable
	clock   *ntpClock
}

func NewGraph(ntpinfo mtypes.NTPInfo, loglevel mtypes.LoggerInfo) *IG {
	return &IG{clock: newNTPClock(ntpinfo, loglevel.LogNTP)}
}

func (g *IG) GetCurrentTime() time.Time {
	return g.clock.now()
}

// SetNHTable replaces the table. It must not be modified afterwards.
func (g *IG) SetNHTable(nh mtypes.NextHopTable) {
	g.lock.Lock()
	defer g.lock.Unlock()
	g.nhTable = nh
}

func (g *IG) GetNHTable() mtypes.NextHopTable {
	g.lock.RLock()
	defer g.lock.RUnlock()
	return g.nhTable
}

func (g *IG) Next(u, v mtypes.Vertex) mtypes.Vertex {
	if next, ok := g.GetNHTable()[u][v]; ok {
		return next
	}
	return mtypes.NodeID_Invalid
}

func (g *IG) Path(u, v mtypes.Vertex) (path []mtypes.Vertex, err error) {
	return Path(g.GetNHTable(), u, v)
}

// Path returns all nodes on the way from u to v.
func Path(nhTable mtypes.NextHopTable, u, v mtypes.Vertex) (path []mtypes.Vertex, err error) {
	footprint := make(map[mtypes.Vertex]bool)
	for u != v {
		if footprint[u] {
			return path, fmt.Errorf("cycle detected in nhTable, s:%v e:%v path:%v", u, v, path)
		}
		next, ok := nhTable[u][v]
		if !ok {
			return path, fmt.Errorf("nhTable[%v][%v] not exist", u, v)
		}
		path = append(path, u)
		footprint[u] = true
		u = next
	}
	return append(path, u), nil
}

func (g *IG) GetBoardcastList(id mtypes.Vertex) (tosend map[mtypes.Vertex]bool) {
	tosend = make(map[mtypes.Vertex]bool)
	for _, element := range g.GetNHTable()[id] {
		tosend[element] = true
	}
	return
}

func (g *IG) GetBoardcastThroughList(self_id mtypes.Vertex, in_id mtypes.Vertex, src_id mtypes.Vertex) (tosend map[mtypes.Vertex]bool, errs []error) {
	tosend = make(map[mtypes.Vertex]bool)
	for check_id := range g.GetBoardcastList(self_id) {
		path, err := g.Path(src_id, check_id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, path_node := range path {
			if path_node == self_id && check_id != in_id {
				tosend[check_id] = true
				continue
			}
		}
	}
	return
}
