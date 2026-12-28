# Etherguard
[English](#) | [中文](README_zh.md)

## Static mode

No dynamic routing, no handshake server.  
Similar to original wireguard , all configs are static.  
Include the route table, you have to configure it in `NextHopTable` section in the config file.

In this mode, there are no any Control Message, no connectivity check.  
Please maintains the predefined topology, otherwise if the relay node offline, part of this network will broken,

## Quick Start
First, edit the `genstatic.yaml`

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
Distance matrix for all nodes: |-       # The left is the starting point, and the upper is the ending point. Inf represents that the two nodes are not connected, and the value represents connected. The size of the value represents the cost of the route (usually latency)
  X 1   2   3   4   5   6
  1 0   1.0 Inf Inf Inf Inf
  2 1.0 0   1.0 1.0 Inf Inf
  3 Inf 1.0 0   1   1.0 Inf
  4 Inf 1.0 1.0 0   Inf 1.0
  5 Inf Inf 1.0 Inf 1.0 Inf
  6 Inf Inf Inf 1.0 Inf 1.0
```
Run this, it will generate the required configuration file
```
./etherguard-go -mode gencfg -cfgmode static -config example_config/static_mode/genstatic.yaml
```

Deploy these configuration files to the corresponding nodes, and then execute  
```
./etherguard-go -config [config path] -mode edge
```

you can turn off unnecessary logs to increase performance after it works.

## Documentation

The topology of this [example_config](./):    
!["Topology"](https://raw.githubusercontent.com/KusakabeSi/EtherGuard-VPN/master/example_config/static_mode/Example_static.png)

Before sending packet, We will set the SrcID to my NodeID. And the DstID will be found from l2fib table. If lookup failed or it's a Broadcast address, It will be set to `Broadcast(65535)`

While receiving packet, if the DstID==NodeID, or DstID==65535, it will receive the packet, and send to correspond tap device. And meanwhile, add the NodeID->SrcMacAddress to l2fib.   
If not, it will lookup from the `Next hop table`, to determine who will be sent of this packet.

Here is an example of the `Next hop table` in this example topology. A yaml formatted nested dictionary. `NhTable[SrcID][DstID]= Next hop ID`

```yaml
NextHopTable:
  1:
    2: 2
    3: 2
  2:
    1: 1
    3: 3

  3:
    1: 2
    2: 2
```

### Broadcast
Broadcast is a special case.

Today I am Node 4, and I received a `Src=1, dst=Broadcast`.  
I should send to Node 6 ONLY without sending it to Node 3.  
Cuz Node 3 should receive it from Node 2 Instead of me.

So if `dst=Broadcast`, I will check src to all my neighbors whether I am a required route of this packet.  
**1 -> 6** : [1 2 4 6] , I am a required route  
**1 -> 3** : [1 2 3] , I am not a required route  
**1 -> 3** : Skip check, packet is coming from it  
So I knows I should send this packet to Node 6 only.


### `Next Hop Table` calculator

This tool can also calculate `Next Hop Table` for you.

Prepare a `path.txt` first, mark all single way latency in it like this:
```
X 1   2   3   4   5   6
1 0   0.5 Inf Inf Inf Inf
2 0.5 0   0.5 0.5 Inf Inf
3 Inf 0.5 0   0.5 0.5 Inf
4 Inf 0.5 0.5 0   Inf 0.5
5 Inf Inf 0.5 Inf 0   Inf
6 Inf Inf Inf 0.5 Inf 0
```
`Inf` means unreachable.

Then use this command to calculate it.

### EdgeNode Config Parameter

<a name="EdgeConfig"></a>EdgeConfig  | Description
--------------    |:-----
[Interface](#Interface)| Interface related config
NodeID            | NodeID. Must be unique in the whole Etherguard network.
NodeName          | Node Name.
PostScript        | Script that will run after initialized
DefaultTTL        | TTL(etherguard layer. not affect ethernet layer)
L2FIBTimeout      | The timeout of the L2FIB table(Similar to ARP table)
PrivKey           | Private key. Same spec as wireguard.
ListenPort        | UDP listen port
[Uplinks](#Uplinks)| Optional. The ISPs of this node, if there are several.
[LogLevel](#LogLevel)| Log related settings
[DynamicRoute](../super_mode/README.md#DynamicRoute)      | Dynamic Route related settings. Not work at static mode.
NextHopTable      | NextHopTable, Next hop = `NhTable[start][destnation]`  
ResetEndPointInterval | Reset the endpoint for peers. You may need this if that peer use DDNS.
[Peers](#Peers)   | Peer info.

<a name="Interface"></a>Interface      | Description
---------------|:-----
[IType](#IType)| Interface type.
Name           | Device name
VPPIFaceID     | VPP Interface ID. Muse be unique in same VPP runtime
VPPBridgeID    | VPP Bridge ID. Fill 0 if you don't use it.
MacAddrPrefix  | Mac address Prefix. Real Mac address=[Prefix]:[NodeID].  
IPv4CIDR       | After starting, call the ip command to add an ip to the tap interface.
IPv4CIDR       | After starting, call the ip command to add an ip to the tap interface.
IPv6LLPrefix   | After starting, call the ip command to add an ip to the tap interface.
MTU            | Interface MTU，only valid on `tap`, `vpp` mode. The default 1384 fits into PPPoE + IPv6. Must be the same on all nodes.
RecvAddr       | Listen address for `*sock` mode(server mode)
SendAddr       | Packet send address for `*sock` mode(client mode)
[L2HeaderMode](#L2HeaderMode)   | For `stdio` mode only for debugging

<a name="IType"></a>IType      | Description
-----------|:-----
dummy          | Dymmy interface, drop any packet received. You need this if you want to setup it as a relay node.
stdio          | Wrtie to stdout，read from stdin. <br>Required parameter: `MacAddrPrefix` && `L2HeaderMode`
udpsock        | Read/Write the raw packet to an udp socket.<br>Required parameter: `RecvAddr` && `SendAddr`
tcpsock        | Read/Write the raw packet to a tcp socket. <br>Required parameter: `RecvAddr` \|\| `SendAddr`
unixsock       | Read/Write the raw packet to an unix socket(SOCK_STREAM mode).<br>Required parameter: `RecvAddr` \|\| `SendAddr`
unixgramsock   | Read/Write the raw packet to an unix socket(SOCK_DGRAM mode)<br>Required parameter: `RecvAddr` \|\| `SendAddr`
unixpacketsock | Read/Write the raw packet to an unix socket(SOCK_SEQPACKET mode).<br>Required parameter: `RecvAddr` \|\| `SendAddr`
fd             | Read/Write the raw packet to specific file descriptor.<br>Required parameter: None. But require environment variable `EG_FD_RX` && `EG_FD_TX`
vpp            | Integrate to VPP by libmemif. <br>Required parameter: `Name` && `VPPIFaceID` && `VPPBridgeID` && `MacAddrPrefix` && `MTU`
tap            | Read/Write to tap device from linux.<br>Required parameter: `Name` && `MacAddrPrefix` && `MTU`<br>Optional Parameter:`IPv4CIDR` , `IPv6CIDR` , `IPv6LLPrefix`

<a name="L2HeaderMode"></a>L2HeaderMode   | Description
---------------|:-----
nochg          | Do not change anything.
kbdbg          | The first 12 bytes will be used for routing selection.<br>But in stdio mode, it is not convenient to use the keyboard to input an Ethernet frame.<br>This mode allows me to quickly generate an Ethernet frame, and debug is more convenient.<br>`b` is converted to ` FF:FF:FF:FF:FF:FF`<br>`2` is converted to `AA:BB:CC:DD:EE:02`<br>Enter `b2aaaaa` and it will become `b"0xffffffffffffaabbccddee02aaaaa"`
noL2           | Remove Ethernet frame while reading<br>Use `FF:FF:FF:FF:FF:FF` while writing

<a name="LogLevel"></a>LogLevel      | Description
------------|:-----
LogLevel    | `debug`,`error`,`slient` for wirefuard logger.
LogTransit  | Log packets that neither the source or destination is self.
LogNormal   | Log packets that either the source or destination is self.
LogControl  | Log for all Control Message.
LogInternal | Log for some internal event
LogNTP      | NTP related logs.

<a name="Peers"></a>Peers      | Description
--------------------|:-----
NodeID              | Node ID.
PubKey              | Public key.
PSKey               | Pre shared key. Must be the same on both sides.
EndPoint            | Peer EndPoint. Used for ISP 1 of the peer, in IPv4 and IPv6 if the domain has both.
[Endpoints](#Uplinks) | Endpoint for each ISP of the peer. Used instead of `EndPoint`.
PersistentKeepalive | PersistentKeepalive, same as wireguard
Static              | Do not write new endpoints to the config file. If the connection is dead, resolve the endpoint again every `ResetEndPointInterval` seconds.

<a name="Uplinks"></a>
#### Several ISPs

A node can use several ISPs at the same time. Number them from 1 to 127, for IPv4 and IPv6 separately. Use the same number for the IPv4 and the IPv6 of the same ISP.

```yaml
ListenPort: 3001
Uplinks:
  v4:
    1: {Interface: ppp0}
    2: {Interface: ppp1}
  v6:
    1: {Interface: ppp0}
Peers:
- NodeID: 2
  PubKey: 8RSl6sMj1jjkHt/OO+hOKpaxvo1ISaqc6eMXx7jheRY=
  Endpoints:
    v4:
      1: isp1.node2.example.com:3001
      2: isp2.node2.example.com:3001
    v6:
      1: isp1.node2.example.com:3001
```

Uplinks   | Description
----------|:-----
Interface | Send and receive only on this interface. For dynamic addresses, it may disappear and come back. Not supported on macOS and BSD.
Bind      | Local address. You need policy routing (`ip rule add from <address> ...`) to send it to the right ISP.
FwMark    | For policy routing by mark (`ip rule add fwmark <mark> ...`). Linux only.
Port      | Default is `ListenPort`.

On the same port, all uplinks need their own `Interface`, or all of them need their own `Bind`. Otherwise use different ports. Without `Uplinks`, there is ISP 1 for IPv4 and IPv6.

Every uplink of this node connects to every uplink of the peer with the same address family. The example above has 2x2 links in IPv4 and 1 in IPv6. Each has its own handshake. To the rest of the network they are a single connection.

* Links are identified by ISP numbers, not by addresses. `Endpoints` only contains initial addresses, a link finds the new address when the other side moves. If one side has a public address, the other side can leave `Endpoints` empty.
* With only one side changing its address at a time, the link stays connected. If both change at the same time, `Static: true` with a domain name connects them again after `ResetEndPointInterval`.
* `wg` shows every link as a peer with the same public key.
* In Super mode and P2P mode, the addresses of all ISPs of other nodes are found automatically.

##### Selection of the link

If there are several links between two nodes, the one-way latency and the loss of each are measured all the time. Both directions are independent, so packets may return through another ISP.

```yaml
LinkSelect:
  Mode: auto
```

LinkSelect          | Description
--------------------|:-----
Mode                | `auto`: use only the best link. This is the default.<br>`redundant`: send every packet on two links, the first one to arrive is used. Prefers two links which have different ISPs on both sides. This doubles the traffic, but you don't notice if one of them fails or loses packets.
ProbeInterval       | Interval of the measurements (sec), default 1. Five times as long without traffic. A link is dead after 3 of them without an answer, so it takes about 4 seconds to change to another one.
Tolerance           | Another link has to be better by this much (ms), default 5
LossPenalty         | How much latency 1% of loss is worth (ms), default 10
HoldTime            | Another link has to be better for this time (sec), default 10. It doubles each time that link fails, up to 10 minutes.
DampingFilterRadius | The latency is the median of the last `2n+1` results, default 4

`LinkMode: redundant` in `Peers` sets the mode for one node. It only affects what this node sends, the other side doesn't need the same setting.

#### Run example config

Execute following command in **Different Terminal**

```
./etherguard-go -config example_config/static_mode/EgNet_edge1.yaml -mode edge
./etherguard-go -config example_config/static_mode/EgNet_edge2.yaml -mode edge
./etherguard-go -config example_config/static_mode/EgNet_edge3.yaml -mode edge
./etherguard-go -config example_config/static_mode/EgNet_edge4.yaml -mode edge
./etherguard-go -config example_config/static_mode/EgNet_edge5.yaml -mode edge
./etherguard-go -config example_config/static_mode/EgNet_edge6.yaml -mode edge
```

The IType of this example config  is `stdio` (keyboard debug), so it will read data from stdin.  
Then input following text in the terminal
```
b1message
```
The `L2HeaderMode` is `kbdbg`, means `Keyboard debug`. So that the first two byte will be convert to `FF:FF:FF:FF:FF:FF`， and `AA:BB:CC:DD:EE:01`. And the `message` is the real payload.

With other debug message, you should be able to see the message in other terminal.

## Next: [Super Mode](../super_mode/README.md)