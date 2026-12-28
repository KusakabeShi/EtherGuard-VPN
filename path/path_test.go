package path

import (
	"testing"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

func TestShouldUpdateSuperWithoutJitterTolerance(t *testing.T) {
	g, err := NewGraph(2, true, mtypes.GraphRecalculateSetting{}, mtypes.NTPInfo{}, mtypes.LoggerInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if g.ShouldUpdate(0.01, 0.01, false) {
		t.Error("unchanged latency must not trigger a recalculation")
	}
	if !g.ShouldUpdate(0.01, 0.5, false) {
		t.Error("changed latency must trigger a recalculation")
	}
}
