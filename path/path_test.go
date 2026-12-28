package path

import (
	"reflect"
	"testing"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

func TestFloydWarshall(t *testing.T) {
	edges, err := ParseDistanceMatrix("X 1 2 3 4\n1 0 1 9 Inf\n2 1 0 1 Inf\n3 9 1 0 1\n4 Inf Inf Inf 0\n")
	if err != nil {
		t.Fatal(err)
	}
	dist, next, err := FloydWarshall(edges)
	if err != nil {
		t.Fatal(err)
	}
	if dist[1][4] != 3 || dist[4][1] != mtypes.Infinity || next[1][4] != 2 {
		t.Errorf("dist %v, next %v", dist, next)
	}
	if path, err := Path(next, 1, 4); err != nil || !reflect.DeepEqual(path, []mtypes.Vertex{1, 2, 3, 4}) {
		t.Errorf("path %v, %v", path, err)
	}
	if _, err := Path(next, 4, 1); err == nil {
		t.Error("found a path which doesn't exist")
	}

	// Broadcasts of node 1 pass through node 2 to node 3, but don't return.
	g := NewGraph(mtypes.NTPInfo{}, mtypes.LoggerInfo{})
	g.SetNHTable(next)
	if tosend, _ := g.GetBoardcastThroughList(2, 1, 1); !reflect.DeepEqual(tosend, map[mtypes.Vertex]bool{3: true}) {
		t.Errorf("forward to %v", tosend)
	}

	dist, next, err = FloydWarshall([]Edge{{1, 2, -5}, {2, 1, 1}})
	if err == nil || dist[1][2] != 0 || next[1][2] != 2 {
		t.Errorf("negative cycle: %v %v %v", dist, next, err)
	}
}
