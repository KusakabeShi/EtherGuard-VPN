# Etherguard
[English](#) | [中文](README_zh.md)

## P2P Mode

P2P Mode is inspired by [tinc](https://github.com/gsliepen/tinc). There is no SuperNode.  
A node only has to know one other node of the network. It finds the others and tries to connect with them directly.  
Routing works like [OSPF](https://en.wikipedia.org/wiki/Open_Shortest_Path_First): all nodes have the same database of links, and each calculates the same routes from it.

## Quick Start
First, edit the `genp2p.yaml`

```yaml
Config output dir: /tmp/eg_gen_static    # Profile output location
Enable generated config overwrite: false # Allow overwrite while output the config
Add NodeID to the interface name: false  # Add NodeID to the interface name in generated edge config
ConfigTemplate for edge node: ""         # Profile Template
Network name: "EgNet"
Edge Node:
  MacAddress prefix: ""                 # Leave blank to generate randomly
  IPv4 range: 192.168.76.0/24           # By the way, the IP part can be omitted.
  IPv6 range: fd95:71cb:a3df:e586::/64  # The only purpose of this field is to call the ip command after startup to add an ip to the tap interface
  IPv6 LL range: fe80::a3df:0/112       # 
Edge Nodes:                             # Node related settings
  1:
    Endpoint(optional): 127.0.0.1:3001
  2:
    Endpoint(optional): 127.0.0.1:3002
  3:
    Endpoint(optional): 127.0.0.1:3003
  4:
    Endpoint(optional): 127.0.0.1:3004
  5:
    Endpoint(optional): 127.0.0.1:3005
  6:
    Endpoint(optional): 127.0.0.1:3006
```

Run this, it will generate the required configuration file
```
./etherguard-go -mode gencfg -cfgmode p2p -config example_config/p2p_mode/genp2p.yaml
```

Deploy these configuration files to the corresponding nodes, and then execute  
```
./etherguard-go -config [config path] -mode edge
```

you can turn off unnecessary logs to increase performance after it works.

## Documentation

### How it works

All messages are `LinkState` control packets between directly connected neighbors. They are never forwarded.

1. **Hello**: sent to every neighbor each `SendPingInterval`, and answered at once. It measures the latency of both directions and shows that the neighbor is alive. Without an answer for `PeerAliveTimeout` the connection is regarded as lost.
2. **Link state**: every node publishes its neighbors, the latencies, and the public keys and endpoints of the neighbors. It also publishes its own local addresses, unless `SkipLocalIP` is enabled. This has a sequence number and is signed with the private key of the node. Others can pass it on, but can't change it.
3. **Reliable delivery**: updates are passed on from neighbor to neighbor, and repeated until they are acknowledged. Each hello also has a hash of the database. If it differs, the neighbors exchange what is missing.
4. **Routes**: every node runs the same [Floyd-Warshall algorithm](https://en.wikipedia.org/wiki/Floyd–Warshall_algorithm) with the same data, so all get the same table. A link is only used if both ends confirm it.
5. **Connections**: a node tries to connect with the others as soon as it has learned their public keys and endpoints. If that isn't possible, other nodes forward the traffic.

### One-way latency and clocks

Latencies are one-way: the time of arrival minus the time at which the other node sent the packet. The clocks don't have to be right, because constant errors cancel out.

If the clock of node `i` is wrong by `o(i)`, the result for `i` to `j` is `latency + o(j) - o(i)`.  
In the sum over a path, the errors of all nodes in between cancel out. What remains is `total latency + o(end) - o(start)`.  
This adds the same constant to every path between the same two nodes, so the shortest path stays the same. Results may be negative.

In P2P mode this has two conditions:
* All nodes use the same data. The reliable delivery takes care of that.
* All results belong to the same errors. If a clock drifts, old and new results don't fit together. That's why a node publishes its latencies again when they have changed by more than `JitterTolerance`.

So P2P mode doesn't need NTP. With `UseNTP`, the clock is corrected slowly and doesn't jump.

### Trust modes

`TrustMode`     | Description
----------------|:-----
`any_joined`    | Default. Once a node has a connection with any node, its public key is announced to the whole network, and all nodes try to connect with it.
`listed_only`   | Only connect directly with nodes in `Peers` of the config. Other nodes still are part of the routes and can be reached through listed ones.<br>Traffic from unlisted nodes is dropped, unless `AcceptUnlisted` is enabled.

Each node chooses its own trust mode.  
`listed_only` checks the NodeID of the source. Packets are decrypted and encrypted again at every hop, so you still have to trust the listed nodes not to forge it.

### Version

The minor version has to be the same, the patch version may differ. `v0.4.0` works with `v0.4.3`, but not with `v0.5.0`.

### Multiple ISPs

`Uplinks` and `Endpoints` work as in [Static Mode](../static_mode/README.md). The addresses of the ISPs of other nodes are found automatically.

### EdgeNode Config Parameter

<a name="P2P"></a>P2P      | Description
------------------------|:-----
UseP2P                  | Enable P2P mode
TrustMode               | `any_joined` or `listed_only`, see [Trust modes](#trust-modes)
AcceptUnlisted          | Accept traffic from unlisted nodes with `listed_only`
SkipLocalIP             | Do not publish the local addresses of this node, and do not use those of others.<br>Local addresses are necessary for direct connections inside of a LAN, and to find IPv6 if only IPv4 endpoints are configured. All nodes of the VPN can see them.
[GraphRecalculateSetting](../super_mode/README.md#GraphRecalculateSetting) | Parameters for the routes, see below

In P2P mode these parameters have the following meaning:

Parameter                 | Description
--------------------------|:-----
SendPingInterval          | Interval of the hellos (sec)
PeerAliveTimeout          | A neighbor is lost after this time without an answer (sec)
AdditionalCost            | Additional cost of forwarding through this node (ms)
DampingFilterRadius       | The latency is the median of the last `2n+1` results
SaveNewPeers              | Save nodes and addresses which were found to the config
JitterTolerance           | Publish a latency again if it has changed by more than this (ms)
JitterToleranceMultiplier | Additional tolerance. 1.1 means another 10% of the RTT
RecalculateCoolDown       | Minimum time between updates because of changed latencies (sec). Lost and new connections are published at once
ManualLatency             | Latency from this node to others, set by hand (ms)

## Note
Preshared keys are disabled in P2P mode, as there is nobody who could distribute a different one for each pair of nodes.
