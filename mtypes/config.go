package mtypes

import (
	"errors"
	"math"
	"strconv"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
)

// Nonnegative integer ID of vertex
type Vertex uint16

const (
	NodeID_Broadcast Vertex = math.MaxUint16 - iota // Normal boardcast, boardcast with route table
	NodeID_Spread    Vertex = math.MaxUint16 - iota // all peers, never forwarded
	NodeID_SuperNode Vertex = math.MaxUint16 - iota
	NodeID_Invalid   Vertex = math.MaxUint16 - iota
	NodeID_Special   Vertex = NodeID_Invalid
)

type EdgeConfig struct {
	Interface             InterfaceConf    `yaml:"Interface"`
	NodeID                Vertex           `yaml:"NodeID"`
	NodeName              string           `yaml:"NodeName"`
	PostScript            string           `yaml:"PostScript"`
	DefaultTTL            uint8            `yaml:"DefaultTTL"`
	L2FIBTimeout          float64          `yaml:"L2FIBTimeout"`
	PrivKey               string           `yaml:"PrivKey"`
	ListenPort            int              `yaml:"ListenPort"`
	FwMark                uint32           `yaml:"FwMark"`
	DisableAf             conn.EnabledAf   `yaml:"DisabledAf"`
	AfPrefer              int              `yaml:"AfPrefer"`
	LogLevel              LoggerInfo       `yaml:"LogLevel"`
	DynamicRoute          DynamicRouteInfo `yaml:"DynamicRoute"`
	NextHopTable          NextHopTable     `yaml:"NextHopTable"`
	ResetEndPointInterval float64          `yaml:"ResetEndPointInterval"`
	Uplinks               UplinkTable      `yaml:"Uplinks,omitempty"`
	LinkSelect            LinkSelectInfo   `yaml:"LinkSelect,omitempty"`
	Peers                 []PeerInfo       `yaml:"Peers"`
}

type SuperConfig struct {
	NodeName                string                  `yaml:"NodeName"`
	PostScript              string                  `yaml:"PostScript"`
	PrivKey                 string                  `yaml:"PrivKey"`
	ListenPort              int                     `yaml:"ListenPort"`
	ListenPort_ManageAPI    string                  `yaml:"ListenPort_ManageAPI"`
	API_Prefix              string                  `yaml:"API_Prefix"`
	FwMark                  uint32                  `yaml:"FwMark"`
	DisableAf               conn.EnabledAf          `yaml:"DisabledAf"`
	Uplinks                 UplinkTable             `yaml:"Uplinks,omitempty"`
	LinkSelect              LinkSelectInfo          `yaml:"LinkSelect,omitempty"`
	PeerAliveTimeout        float64                 `yaml:"PeerAliveTimeout"`
	SendPingInterval        float64                 `yaml:"SendPingInterval"`
	DampingFilterRadius     uint64                  `yaml:"DampingFilterRadius"`
	LogLevel                LoggerInfo              `yaml:"LogLevel"`
	Passwords               Passwords               `yaml:"Passwords"`
	GraphRecalculateSetting GraphRecalculateSetting `yaml:"GraphRecalculateSetting"`
	NextHopTable            NextHopTable            `yaml:"NextHopTable"`
	EdgeTemplate            string                  `yaml:"EdgeTemplate"`
	UsePSKForInterEdge      bool                    `yaml:"UsePSKForInterEdge"`
	PSKSecret               string                  `yaml:"PSKSecret,omitempty"` // must be the same on all supernodes
	ResetEndPointInterval   float64                 `yaml:"ResetEndPointInterval"`
	Peers                   []SuperPeerInfo         `yaml:"Peers"`

	// Settings from before v0.4.0
	PrivKeyV4 string `yaml:"PrivKeyV4,omitempty"`
	PrivKeyV6 string `yaml:"PrivKeyV6,omitempty"`
}

// Check returns an error if the config is for an older version.
func (c *SuperConfig) Check() error {
	if c.PrivKeyV4+c.PrivKeyV6 != "" {
		return errors.New("PrivKeyV4 and PrivKeyV6 were replaced by PrivKey in v0.4.0. All edges need its public key in Supernodes")
	}
	return nil
}

type Passwords struct {
	ShowState   string `yaml:"ShowState"`
	AddPeer     string `yaml:"AddPeer"`
	DelPeer     string `yaml:"DelPeer"`
	UpdatePeer  string `yaml:"UpdatePeer"`
	UpdateSuper string `yaml:"UpdateSuper"`
}

type InterfaceConf struct {
	IType         string `yaml:"IType"`
	Name          string `yaml:"Name"`
	VPPIFaceID    uint32 `yaml:"VPPIFaceID"`
	VPPBridgeID   uint32 `yaml:"VPPBridgeID"`
	MacAddrPrefix string `yaml:"MacAddrPrefix"`
	IPv4CIDR      string `yaml:"IPv4CIDR"`
	IPv6CIDR      string `yaml:"IPv6CIDR"`
	IPv6LLPrefix  string `yaml:"IPv6LLPrefix"`
	MTU           uint16 `yaml:"MTU"`
	RecvAddr      string `yaml:"RecvAddr"`
	SendAddr      string `yaml:"SendAddr"`
	L2HeaderMode  string `yaml:"L2HeaderMode"`
}

type PeerInfo struct {
	NodeID              Vertex `yaml:"NodeID"`
	PubKey              string `yaml:"PubKey"`
	PSKey               string `yaml:"PSKey"`
	EndPoint            string `yaml:"EndPoint"` // ISP 1 of the peer, in each address family it resolves to
	PersistentKeepalive uint32 `yaml:"PersistentKeepalive"`
	Static              bool   `yaml:"Static"`

	Endpoints EndpointTable `yaml:"Endpoints,omitempty"` // takes precedence over EndPoint
	LinkMode  string        `yaml:"LinkMode,omitempty"`  // default: Mode of LinkSelect
}

const (
	LinkAuto      = "auto"      // use the best link
	LinkRedundant = "redundant" // send everything on two links
)

// LinkSelectInfo describes which link is used if there are several between two nodes. 0 means the default.
type LinkSelectInfo struct {
	Mode                string  `yaml:"Mode,omitempty"`                // LinkAuto (default) or LinkRedundant
	ProbeInterval       float64 `yaml:"ProbeInterval,omitempty"`       // seconds, 1
	Tolerance           float64 `yaml:"Tolerance,omitempty"`           // ms another link has to be better, 5
	LossPenalty         float64 `yaml:"LossPenalty,omitempty"`         // ms for 1% of loss, 10
	HoldTime            float64 `yaml:"HoldTime,omitempty"`            // seconds another link has to be better, 10
	DampingFilterRadius uint64  `yaml:"DampingFilterRadius,omitempty"` // latency is the median of 2n+1 values, 4
}

type SuperPeerInfo struct {
	NodeID         Vertex  `yaml:"NodeID"`
	Name           string  `yaml:"Name"`
	PubKey         string  `yaml:"PubKey"`
	PSKey          string  `yaml:"PSKey"`
	AdditionalCost float64 `yaml:"AdditionalCost"`
	SkipLocalIP    bool    `yaml:"SkipLocalIP"`
	EndPoint       string  `yaml:"EndPoint"`
	ExternalIP     string  `yaml:"ExternalIP"` // of ISP 1

	Endpoints EndpointTable `yaml:"Endpoints,omitempty"` // takes precedence over EndPoint
}

type LoggerInfo struct {
	LogLevel    string `yaml:"LogLevel"`
	LogTransit  bool   `yaml:"LogTransit"`
	LogNormal   bool   `yaml:"LogNormal"`
	DumpNormal  bool   `yaml:"DumpNormal"`
	LogControl  bool   `yaml:"LogControl"`
	LogInternal bool   `yaml:"LogInternal"`
	LogNTP      bool   `yaml:"LogNTP"`
}

func (v *Vertex) ToString() string {
	switch *v {
	case NodeID_Broadcast:
		return "Boardcast"
	case NodeID_Spread:
		return "Spread"
	case NodeID_SuperNode:
		return "Super"
	case NodeID_Invalid:
		return "Invalid"
	default:
		return strconv.Itoa(int(*v))
	}
}

type DynamicRouteInfo struct {
	SendPingInterval    float64   `yaml:"SendPingInterval"`
	PeerAliveTimeout    float64   `yaml:"PeerAliveTimeout"`
	ConnNextTry         float64   `yaml:"ConnNextTry"`
	AdditionalCost      float64   `yaml:"AdditionalCost"`
	DampingFilterRadius uint64    `yaml:"DampingFilterRadius"`
	SaveNewPeers        bool      `yaml:"SaveNewPeers"`
	SuperNode           SuperInfo `yaml:"SuperNode"`
	P2P                 P2PInfo   `yaml:"P2P"`
	NTPConfig           NTPInfo   `yaml:"NTPConfig"`
}

type NTPInfo struct {
	UseNTP           bool     `yaml:"UseNTP"`
	MaxServerUse     int      `yaml:"MaxServerUse"`
	SyncTimeInterval float64  `yaml:"SyncTimeInterval"`
	NTPTimeout       float64  `yaml:"NTPTimeout"`
	Servers          []string `yaml:"Servers"`
}

type SuperInfo struct {
	UseSuperNode         bool            `yaml:"UseSuperNode"`
	Supernodes           []SupernodeInfo `yaml:"Supernodes"`
	SkipLocalIP          bool            `yaml:"SkipLocalIP"`
	AdditionalLocalIP    []string        `yaml:"AdditionalLocalIP"`
	SuperNodeInfoTimeout float64         `yaml:"SuperNodeInfoTimeout"`

	// Settings from before v0.4.0
	PubKeyV4           string `yaml:"PubKeyV4,omitempty"`
	PubKeyV6           string `yaml:"PubKeyV6,omitempty"`
	EndpointEdgeAPIUrl string `yaml:"EndpointEdgeAPIUrl,omitempty"`
}

// SupernodeInfo tells an edge how to connect with a supernode.
type SupernodeInfo struct {
	PubKey    string        `yaml:"PubKey"`
	PSKey     string        `yaml:"PSKey"`
	EndPoint  string        `yaml:"EndPoint"` // ISP 1 of the supernode, in each address family it resolves to
	Endpoints EndpointTable `yaml:"Endpoints,omitempty"`
}

// Check returns an error if the config is for an older version or incomplete.
func (s *SuperInfo) Check() error {
	if !s.UseSuperNode {
		return nil
	}
	if s.PubKeyV4+s.PubKeyV6+s.EndpointEdgeAPIUrl != "" {
		return errors.New("PubKeyV4, PubKeyV6, EndpointV4, EndpointV6 and EndpointEdgeAPIUrl were replaced by Supernodes in v0.4.0")
	}
	if len(s.Supernodes) == 0 {
		return errors.New("Supernodes is empty")
	}
	return nil
}

const (
	TrustAnyJoined  = "any_joined"  // connect with every node that has a connection with a known node
	TrustListedOnly = "listed_only" // connect only with nodes in the config
)

type P2PInfo struct {
	UseP2P                  bool                    `yaml:"UseP2P"`
	TrustMode               string                  `yaml:"TrustMode"`      // TrustAnyJoined (default) or TrustListedOnly
	AcceptUnlisted          bool                    `yaml:"AcceptUnlisted"` // TrustListedOnly: accept what listed nodes forward from others
	SkipLocalIP             bool                    `yaml:"SkipLocalIP"`    // don't publish local addresses, and don't use those of others
	GraphRecalculateSetting GraphRecalculateSetting `yaml:"GraphRecalculateSetting"`
}

type GraphRecalculateSetting struct {
	StaticMode                bool      `yaml:"StaticMode"`
	ManualLatency             DistTable `yaml:"ManualLatency"`
	JitterTolerance           float64   `yaml:"JitterTolerance"`
	JitterToleranceMultiplier float64   `yaml:"JitterToleranceMultiplier"`
	RecalculateCoolDown       float64   `yaml:"RecalculateCoolDown"`
}

type DistTable map[Vertex]map[Vertex]float64
type NextHopTable map[Vertex]map[Vertex]Vertex

// Lookup returns the value for these nodes. NodeID_Broadcast matches all nodes.
func (t DistTable) Lookup(src, dst Vertex) (float64, bool) {
	for _, s := range []Vertex{src, NodeID_Broadcast} {
		for _, d := range []Vertex{dst, NodeID_Broadcast} {
			if v, ok := t[s][d]; ok {
				return v, true
			}
		}
	}
	return 0, false
}

// Infinity is the distance to an unreachable node.
const Infinity = float64(99999)

const chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
