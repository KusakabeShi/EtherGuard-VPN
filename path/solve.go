package path

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	yaml "gopkg.in/yaml.v2"
)

// This file calculates routes offline, for static mode.

type Fullroute struct {
	Next mtypes.NextHopTable `yaml:"NextHopTable"`
	Dist mtypes.DistTable    `yaml:"DistanceTable"`
}

// Edge is a one-way connection.
type Edge struct {
	Src, Dst mtypes.Vertex
	Latency  float64
}

// Nodes returns all nodes which have an edge, sorted.
func Nodes(edges []Edge) (nodes []mtypes.Vertex) {
	for _, e := range edges {
		nodes = append(nodes, e.Src, e.Dst)
	}
	slices.Sort(nodes)
	return slices.Compact(nodes)
}

// FloydWarshall returns the shortest paths. In case of a negative cycle, it returns an error, and
// the result for the edges with all negative values set to 0.
func FloydWarshall(edges []Edge) (dist mtypes.DistTable, next mtypes.NextHopTable, err error) {
	vert := Nodes(edges)
	dist = make(mtypes.DistTable)
	next = make(mtypes.NextHopTable)
	for _, u := range vert {
		dist[u] = make(map[mtypes.Vertex]float64)
		next[u] = make(map[mtypes.Vertex]mtypes.Vertex)
		for _, v := range vert {
			dist[u][v] = mtypes.Infinity
		}
		dist[u][u] = 0
	}
	for _, e := range edges {
		if e.Src != e.Dst && e.Latency < mtypes.Infinity {
			dist[e.Src][e.Dst] = e.Latency
			next[e.Src][e.Dst] = e.Dst
		}
	}
	for _, k := range vert {
		for _, i := range vert {
			for _, j := range vert {
				if dist[i][k] < mtypes.Infinity && dist[k][j] < mtypes.Infinity && dist[i][j] > dist[i][k]+dist[k][j] {
					dist[i][j] = dist[i][k] + dist[k][j]
					next[i][j] = next[i][k]
				}
			}
		}
	}
	for i := range dist {
		if dist[i][i] < 0 {
			positive := slices.Clone(edges)
			for i := range positive {
				positive[i].Latency = max(positive[i].Latency, 0)
			}
			dist, next, _ = FloydWarshall(positive)
			return dist, next, errors.New("negative cycle detected")
		}
	}
	return
}

func printExample() {
	fmt.Println(`X 1   2   3   4   5   6
1 0   0.5 Inf Inf Inf Inf
2 0.5 0   0.5 0.5 Inf Inf
3 Inf 0.5 0   0.5 0.5 Inf
4 Inf 0.5 0.5 0   Inf 0.5
5 Inf Inf 0.5 Inf 0   Inf
6 Inf Inf Inf 0.5 Inf 0`)
}

func ParseDistanceMatrix(input string) ([]Edge, error) {
	lines := strings.Split(input, "\n")
	verts := strings.Fields(lines[0])
	ret := make([]Edge, 0, len(verts)*len(verts))
	for li, line := range lines[1:] {
		element := strings.Fields(line)
		if len(element) == 0 {
			continue
		}
		src, err := mtypes.String2NodeID(element[0])
		if err != nil {
			return ret, err
		}
		if len(element) != len(verts) {
			return ret, fmt.Errorf("parse error at line %v: element number mismatch to node id number", li)
		}
		for ei, sval := range element[1:] {
			val, err := mtypes.String2Float64(sval)
			if err != nil {
				return ret, err
			}
			dst, err := mtypes.String2NodeID(verts[ei+1])
			if err != nil {
				return ret, err
			}
			if src != dst && val != mtypes.Infinity {
				ret = append(ret, Edge{src, dst, val})
			}
		}
	}
	return ret, nil
}

func Solve(filePath string, pe bool) error {
	if pe {
		printExample()
		return nil
	}
	input, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	edges, err := ParseDistanceMatrix(string(input))
	if err != nil {
		return err
	}
	dist, next, err := FloydWarshall(edges)
	if err != nil {
		fmt.Println("Error:", err)
	}
	rr, _ := yaml.Marshal(Fullroute{Dist: dist, Next: next})
	fmt.Print(string(rr))

	fmt.Println("\nHuman readable:")
	fmt.Println("src\tdist\t\tpath")
	for _, u := range Nodes(edges) {
		for _, v := range Nodes(edges) {
			if u != v {
				path, _ := Path(next, u, v)
				fmt.Printf("%d -> %d\t%3f\t%s\n", u, v, dist[u][v], fmt.Sprint(path))
			}
		}
	}
	return nil
}
