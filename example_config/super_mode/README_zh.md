# Etherguard
[English](README.md) | [中文](#)

## Super Mode

此模式是受到[n2n](https://github.com/ntop/n2n)的啟發，分為SuperNode和EdgeNode兩種節點  
EdgeNode首先和SuperNode建立連線，藉由SuperNode交換其他EdgeNode的資訊  
由SuperNode執行[Floyd-Warshall演算法](https://zh.wikipedia.org/zh-tw/Floyd-Warshall算法)，並把計算結果分發給EdgeNode  


## Quick start

首先按需求修改`gensuper.yaml`

```yaml
Config output dir: /tmp/eg_gen
Enable generated config overwrite: false # 檔輸設定檔允許overwrite
Add NodeID to the interface name: false  # 生成的config的interface name是否包含NodeID
ConfigTemplate for super node: ""
ConfigTemplate for edge node: ""
Network name: eg_net
Super Node:
  Listen port: 3456
  API prefix: /eg_net/eg_api            # HTTP ManageAPI 的路徑
  Endpoint(IPv4)(optional): example.com
  Endpoint(IPv6)(optional): example.com
Edge Node:
  Node IDs: "[1~10,11,19,23,29,31,55~66,88~99]"
  MacAddress prefix: ""                 # 留空隨機產生
  IPv4 range: 192.168.76.0/24           # IP的部分可以直接省略沒關係
  IPv6 range: fd95:71cb:a3df:e586::/64  # 這個欄位唯一的目的只是在啟動以後，調用ip命令，幫tap接口加個ip  
  IPv6 LL range: fe80::a3df:0/112       # 和VPN本身運作完全無關  
```
如果要[多個SuperNode](#Supernodes)，加上這一段
```yaml
Additional Super Nodes:
- Listen port: 3456
  API prefix: /eg_net/eg_api
  Endpoint(IPv4)(optional): example2.com
  Endpoint(IPv6)(optional): example2.com
```
接著執行這個，就會生成所需設定檔了。
```
$ ./etherguard-go -mode gencfg -cfgmode super -config example_config/super_mode/gensuper.yaml
```

把一個super，2個edge分別搬去三台機器  
或是2台機器，super和edge可以是同一台

在Supernode執行  
```
./etherguard-go -config [設定檔位置] -mode super
```
在EdgeNode執行  
```
./etherguard-go -config [設定檔位置] -mode edge
```

## Documentation

在了解Super Mode的運作之前，建議您先閱讀[Static Mode的運作](../static_mode/README_zh.md)方法，再閱讀本篇會比較好


在EdgeNode的SuperMode下，設定檔裡面的`NextHopTable`以及`Peers`是無效的。  
這些資訊都是從SuperNode上面下載  
同時，SuperNode會幫每個連線生成pre-shared key，分發給edge使用(如果啟用`UsePSKForInterEdge`的話)。  

### 運作方式

EdgeNode和SuperNode之間只有一條加密的連線，所有的資訊都從裡面走，不需要另外開HTTP給EdgeNode使用。

1. **連線**：EdgeNode定期從自己的每個ISP發送`Hello`給SuperNode，所以SuperNode知道每個ISP的外部地址。EdgeNode也會回報自己的本地地址
2. **交換節點資訊**：SuperNode把所有節點的公鑰、地址、pre-shared key以及共用參數分發給每個EdgeNode
3. **打洞並測量延遲**：EdgeNode嘗試和所有節點直連，連上之後互相發送`Hello`，測量單向延遲，並回報給SuperNode。封包不會被轉發，所以只會測到可以直連的節點
4. **計算路由**：SuperNode加上`AdditionalCost`，計算轉發表，有變動就分發給所有EdgeNode

單向延遲不需要準確的時鐘，固定的誤差會互相抵銷，原因請見[P2P Mode](../p2p_mode/README_zh.md#單向延遲與時鐘)。所以Super Mode也不需要NTP，但是沒有NTP的話，`super/state`顯示的延遲會包含時鐘誤差。

UDP是不可靠的，所以每份資訊都有版本(內容的雜湊值)。`Hello`會帶上雙方各自擁有的版本，發現不同就下載缺少的部分，直到完整收到為止。

SuperNode離線時，EdgeNode之間的連線不受影響，繼續使用最後的轉發表。重新啟動SuperNode也不會中斷流量。但是EdgeNode不會把這些資訊存檔，所以在SuperNode離線期間重新啟動的EdgeNode，要等SuperNode恢復才能連線。

### <a name="AdditionalCost"></a>AdditionalCost
有了各個節點的延遲以後，還不會立刻計算`Floyd-Warshall`，而是要先加上`AdditionalCost`  

以這張圖片的情境為例:  
![EGS08](https://raw.githubusercontent.com/KusakabeSi/EtherGuard-VPN/master/example_config/super_mode/EGS08.png)  
Path    | Latency |Cost|Win
--------|:--------|:---|:--
A->B->C | 3ms     | 3  | O
A->C    | 4ms     | 4  |

但是這個情境，3ms 4ms 只相差1ms  
為了這1ms而多繞一趟實在浪費，而且轉發本身也要時間

每個節點有了`AdditionalCost`參數，就能設定經過這個節點轉發，所需額外增加的成本

假如ABC全部設定了`AdditionalCost=10`
Path    | Latency |AdditionalCost|Cost|Win
--------|:--------|:-------------|:---|:--
A->B->C | 3ms     | 20           | 23 |
A->C    | 4ms     | 10           | 14 | O

A->C 就換選擇直連，不會為了省下1ms而繞路  
這邊`AdditionalCost=10`可以解釋為: 必須能省下10ms，才會繞這條路

這個參數也有別的用途  
針對流量比較貴的節點，可以設定`AdditionalCost=10000`  
別人就不會走他中轉了，而是盡量繞別的路，或是直連  
除非別條路線全掛，只剩這挑Cost 10000的路線

還有一個用法，全部節點都設定`AdditionalCost=10000`  
無視延遲，全節點都盡量直連，打動失敗才繞路

### 結束EdgeNode
以下情況，EdgeNode的程式會結束，並在log中說明原因。有多個SuperNode時，要全部都拒絕才會結束
* 版本號不匹配（小版本可以不同）
* 該Edge的NodeID配置錯誤
* 該Edge被刪除

<a name="Supernodes"></a>
## 多個SuperNode

SuperNode故障時，已經連線的節點還能繼續運作，但是無法應對變化：地址改變、線路中斷、新節點加入。設定多個SuperNode就能避免這個問題。

```yaml
DynamicRoute:
  SuperNode:
    UseSuperNode: true
    Supernodes:
    - PubKey: j6+qNLYwGLILh4VKXc2fGeQy828RnRasA6zKHk3T/kw=
      PSKey: Ld8FN/TNcmR21xdhMTCSeZBxrJ1z+FFvnQSnTwSxgUE=
      EndPoint: super1.example.com:3456
    - PubKey: 10CPQrpXKqXxnjtpdxDwnYqLglnuRnCFsiSAjxMrMTc=
      PSKey: 2eOq1sJlEs3No80xYOaKJ059ElgRaSveyMu9IyQG3X8=
      EndPoint: super2.example.com:3456
```

SuperNode之間不需要互相連線，各自獨立運作。EdgeNode同時連線到全部的SuperNode，向每一個回報，但只採用其中一個的轉發表和參數。
所有EdgeNode用同樣的規則挑選，才會採用同一個：在線的EdgeNode最多的優先，相同時選最久沒有變化的，再相同就選公鑰最小的。

請注意:
* 每個SuperNode有自己的`PrivKey`，但是`Peers`裡面的NodeID和PubKey要一致。使用ManageAPI新增或刪除節點時，每個SuperNode都要操作一次
* 如果啟用`UsePSKForInterEdge`，所有SuperNode的`PSKSecret`必須相同，否則EdgeNode之間會因為pre-shared key不同而無法連線
* 只要有任何一個SuperNode的`Peers`列出某節點，其他EdgeNode就會和它連線
* 每個EdgeNode都要能連到每個SuperNode。如果某個EdgeNode連不到其他節點正在使用的SuperNode，它的轉發表可能和別人不同，它發出的廣播(例如ARP)就可能遺失或重複

## 多個ISP

EdgeNode和SuperNode都可以有[多個ISP](../static_mode/README_zh.md#Uplinks)，設定方式和Static Mode相同。SuperNode會把每個ISP的外部地址都告訴其他節點，所以不需要手動設定。
```yaml
Uplinks:
  v4:
    1: {Interface: ppp0}
    2: {Interface: ppp1}
```
SuperNode自己有多個ISP的話，用`Endpoints`取代`EndPoint`，EdgeNode就會從每個ISP連線
```yaml
    Supernodes:
    - PubKey: j6+qNLYwGLILh4VKXc2fGeQy828RnRasA6zKHk3T/kw=
      Endpoints:
        v4:
          1: isp1.example.com:3456
          2: isp2.example.com:3456
        v6:
          1: isp1.example.com:3456
```

IPv4和IPv6是不同的鏈路，會同時和SuperNode連線。否則像下圖這樣，SuperNode只知道Node02的IPv6地址，就不能幫助Node01和Node02打洞
![OneChannel](https://raw.githubusercontent.com/KusakabeSi/EtherGuard-VPN/master/example_config/super_mode/EGS04.png)

## HTTP Manage API
SuperNode有5個HTTP Manage API，給前端使用，幫助管理整個網路。EdgeNode不會用到，所以可以只監聽本機(`ListenPort_ManageAPI: 127.0.0.1:3456`)，留空則關閉。  
密碼會以明文傳送，要從外部存取的話，建議使用nginx反代理成https

### super/state  
```bash
curl "http://127.0.0.1:3456/eg_net/eg_api/manage/super/state?Password=passwd_showstate"
```  
可以給前端看的，用來顯示現在各節點之間的單向延遲狀況  
之後可以用來畫力導向圖。

這個json下載下來有一個叫做`infinity`的欄位，值應該永遠是99999  
因為json沒辦法表達無限大。所以大於這個數值的就是無限大，不可達的意思  
這個數值是編譯時決定的，一般不會動。但保留變更的彈性  
所以有這個欄位，前端顯示時看到數值大於這個，就視為不可達，不用畫線了

返回值範例:
```json
{
  "PeerInfo": {
    "1": {
      "Name": "Node_01",
      "LastSeen": "2021-12-05 21:21:56.039750832 +0000 UTC m=+23.401193649"
    },
    "2": {
      "Name": "Node_02",
      "LastSeen": "2021-12-05 21:21:57.711616169 +0000 UTC m=+25.073058986"
    }
  },
  "Infinity": 99999,
  "Edges": {
    "1": {
      "2": 0.002179297
    },
    "2": {
      "1": -0.00030252
    }
  },
  "Edges_Nh": {
    "1": {
      "2": 0.012179297
    },
    "2": {
      "1": 0.00969748
    }
  },
  "NhTable": {
    "1": {
      "2": 2
    },
    "2": {
      "1": 1
    }
  },
  "Dist": {
    "1": {
      "1": 0,
      "2": 0.012179297
    },
    "2": {
      "1": 0.00969748,
      "2": 0
    }
  },
  "Dist_noAC": {
    "1": {
      "1": 0,
      "2": 0.002179297
    },
    "2": {
      "1": -0.00030252,
      "2": 0
    }
  }
}
```

欄位意義:  
1. PeerInfo: 節點id，名稱，上次上線時間
2. Edges: 節點**直連的延遲**(秒)，99999或是缺失代表不可達(打洞失敗)。時鐘有誤差時可能是負數
3. Edges_Nh: 加上AdditionalCost之後的結果，也就是計算路由時使用的數值
4. NhTable: 計算結果
5. Dist: 節點走**Etherguard之後的延遲**，包含AdditionalCost
6. Dist_noAC: 同上，不包含AdditionalCost

### peer/add
再來是新增peer，可以不用重啟Supernode就新增Peer

範例:  
```bash
curl -X POST "http://127.0.0.1:3456/eg_net/eg_api/manage/peer/add?Password=passwd_addpeer" \
 -H "Content-Type: application/x-www-form-urlencoded" \
 -d "NodeID=100&Name=Node_100&PubKey=DG%2FLq1bFpE%2F6109emAoO3iaC%2BshgWtdRaGBhW3soiSI%3D&AdditionalCost=1000&PSKey=w5t64vFEoyNk%2FiKJP3oeSi9eiGEiPteZmf2o0oI2q2U%3D&SkipLocalIP=false"
```
參數:
1. URL query: Password: 新增peer用的密碼，在設定檔配置
1. Post body:
    1. NodeID: Node ID
    1. Name: 節點名稱
    1. PubKey: Public Key
    1. PSKey: Pre shared Key
    1. AdditionalCost: 此節點進行封包轉發的額外成本。單位: 毫秒
    1. SkipLocalIP: 是否使該節點不使用Local IP
    1. NextHopTable: 如果你的super node的`GraphRecalculateSetting`是static mode，那麼你需要在這提供一張新的`NextHopTable`，json格式

返回值:
1. http code != 200: 出錯原因  
2. http code == 200，一份edge的參考設定檔  
    * 會根據 `edgetemplate` 裡面的內容，再填入使用者的資訊(nodeid/name/pubkey)
    * 方便使用者複製貼上

### peer/del  
有兩種刪除模式，分別是使用Password刪除，以及使用privkey刪除。  
設計上分別是給管理員使用，或是給加入網路的人，想離開網路使用

使用Password刪除可以刪除任意節點，以上面新增的節點為例，使用這個API即可刪除剛剛新增的節點
```bash
curl "http://127.0.0.1:3456/eg_net/eg_api/manage/peer/del?Password=passwd_delpeer&NodeID=100"
```

也可以使用privkey刪除，同上，但是只要附上privkey參數就好
```bash
curl "http://127.0.0.1:3456/eg_net/eg_api/manage/peer/del?PrivKey=iquaLyD%2BYLzW3zvI0JGSed9GfDqHYMh%2FvUaU0PYVAbQ%3D"
```

參數:
1. URL query: 
    1. Password: 刪除peer用的密碼，在設定檔配置
    1. nodeid: 你想刪除的Node ID
    1. privkey: 該節點的私鑰

返回值:
1. http code != 200: 錯誤訊息
2. http code == 200: 被刪除的nodeID  

### peer/update
更新節點的一些參數
```bash
curl -X POST "http://127.0.0.1:3456/eg_net/eg_api/manage/peer/update?Password=passwd_updatepeer&NodeID=1" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "AdditionalCost=10&SkipLocalIP=false"
```

### super/update
更新SuperNode的一些參數
```bash
curl -X POST "http://127.0.0.1:3456/eg_net/eg_api/manage/super/update?Password=passwd_updatesuper" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "SendPingInterval=15&PeerAliveTimeout=70&DampingFilterRadius=3"
```

### SuperNode Config Parameter

Key                 | Description
--------------------|:-----
NodeName            | 節點名稱
PostScript          | 初始化完畢之後要跑的腳本
PrivKey             | 私鑰
ListenPort          | udp監聽埠
[Uplinks](../static_mode/README_zh.md#Uplinks) | 選填。SuperNode有多個ISP時使用
ListenPort_ManageAPI| HTTP ManageAPI 的監聽埠，或是`地址:埠`。留空則關閉
API_Prefix          | HTTP API prefix
PeerAliveTimeout    | 判定斷線Timeout(秒)
SendPingInterval    | EdgeNode 之間測量延遲的間隔(秒)
DampingFilterRadius | 防抖用低通濾波器的window半徑
[LogLevel](../static_mode/README_zh.md#LogLevel)| 紀錄log
[Passwords](#Passwords) | HTTP ManageAPI 的密碼，5個API密碼是獨立的
[GraphRecalculateSetting](#GraphRecalculateSetting) | 一些和[Floyd-Warshall演算法](https://zh.wikipedia.org/zh-tw/Floyd-Warshall算法)相關的參數
[NextHopTable](../static_mode/README_zh.md#NextHopTable) | StaticMode 模式下使用的轉發表
EdgeTemplate        | HTTP ManageAPI `peer/add` 返回的edge的參考設定檔
UsePSKForInterEdge  | 幫Edge生成PreSharedKey，供edge之間直接連線使用
PSKSecret           | 用來生成上述PreSharedKey的密碼。只有一個SuperNode時可以省略，[多個SuperNode](#Supernodes)必須相同
ResetEndPointInterval | 重新解析離線節點的`EndPoint`域名的間隔(秒)
[Peers](#EdgeNodes)     | EdgeNode資訊

<a name="Passwords"></a>Passwords      | Description
--------------------|:-----
ShowState   | HTTP ManageAPI `super/state` 的密碼
AddPeer     | HTTP ManageAPI `peer/add` 的密碼
DelPeer     | HTTP ManageAPI `peer/del` 的密碼
UpdatePeer  | HTTP ManageAPI `peer/update` 的密碼
UpdateSuper | HTTP ManageAPI `super/update` 的密碼

<a name="GraphRecalculateSetting"></a>GraphRecalculateSetting      | Description
--------------------|:-----
StaticMode                 | 關閉`Floyd-Warshall`演算法，只使用設定檔提供的`NextHopTable`。SuperNode單純用來輔助打洞
ManualLatency              | 手動設定延遲，不採用EdgeNode回報的延遲(單位: 毫秒)<br> 特殊值65535匹配任何目標
JitterTolerance            | 抖動容許誤差(毫秒)，一次37ms，一次39ms，不會觸發重新計算<br>比較對象是上次更新使用的值。如果37 37 41 43 .. 100 ，每次變動一點點，總變動量超過域值還是會更新
JitterToleranceMultiplier  | 抖動容許誤差的放大係數，高ping的話允許更多誤差<br>https://www.desmos.com/calculator/raoti16r5n
RecalculateCoolDown        | Floyd-Warshal是O(n^3)時間複雜度，不能太常算。<br>設個冷卻時間<br>有節點加入/斷線觸發的重新計算，無視這個CoolDown

<a name="EdgeNodes"></a>Peers      | Description
--------------------|:-----
NodeID              | 節點ID
PubKey              | 公鑰
PSKey               | 預共享金鑰
[AdditionalCost](#AdditionalCost)      | 繞路成本(單位: 毫秒)<br>設定-1代表使用EdgeNode自身設定
SkipLocalIP         | 打洞時，不使用EdgeNode回報的本地IP，僅使用SuperNode蒐集到的外部IP
EndPoint            | SuperNode啟動時，主動向Edge連線的Endpoint
Endpoints           | 同上，指定[每個ISP](../static_mode/README_zh.md#Uplinks)的地址，會取代`EndPoint`
ExternalIP          | 針對沒開Nat Reflection，又要把SuperNode和EdgeNode跑在同一内網的情境使用<br>沒有Nat Reflection，SuperNode無法讀取內網EdgeNode的外部IP，只能手動指定了<br>代表ISP 1的地址

### EdgeNode Config Parameter

#### [EdgeConfig Root](../static_mode/README_zh.md#EdgeConfig)

<a name="DynamicRoute"></a>DynamicRoute      | Description
--------------------|:-----
SendPingInterval     | 發送Hello訊息的間隔(秒)。SuperMode使用SuperNode的設定
PeerAliveTimeout     | 被標記為離線所需的無反應時間(秒)。SuperMode使用SuperNode的設定
ConnNextTry          | 被標記以後，嘗試下一個endpoint的間隔(秒)
[AdditionalCost](#AdditionalCost)     | 繞路成本(毫秒)。僅限SuperNode設定-1時生效
SaveNewPeers         | 是否把下載來的鄰居資訊存到本地設定檔裡面
[SuperNode](#SuperNode)          | SuperNode相關設定
[P2P](../p2p_mode/README_zh.md#P2P)                  | P2P相關設定，SuperMode用不到
[NTPConfig](#NTPConfig)          | NTP時間同步相關設定

<a name="SuperNode"></a>SuperNode      | Description
---------------------|:-----
UseSuperNode         | 是否啟用SuperNode
Supernodes           | SuperNode列表，見下表。可以有[多個](#Supernodes)
SkipLocalIP          | 不回報本地IP，避免和其他Edge內網直連
AdditionalLocalIP    | 額外回報的本地地址，格式為`地址:埠`。例如手動設定的port forwarding
SuperNodeInfoTimeout | SuperNode多久沒有回應就視為離線(秒)，改用其他SuperNode。全部離線時，如果`UseP2P=true`就切換成[P2P模式](../p2p_mode/README_zh.md)，否則繼續使用最後的轉發表

Supernodes           | Description
---------------------|:-----
PubKey               | SuperNode的公鑰
PSKey                | 和SuperNode通訊用的PreShared Key
EndPoint             | SuperNode的地址，代表ISP 1。域名同時有IPv4和IPv6時兩個都用
Endpoints            | SuperNode[每個ISP](../static_mode/README_zh.md#Uplinks)的地址，會取代`EndPoint`


<a name="NTPConfig"></a>NTPConfig      | Description
--------------------|:-----
UseNTP            | 是否使用NTP同步時間
MaxServerUse      | 向多少NTP伺服器發送請求
SyncTimeInterval  | 多久同步一次時間
NTPTimeout        | NTP伺服器連線Timeout
Servers           | NTP伺服器列表
   
## 打洞可行性
對於不同的NAT type，打洞的可行性可以參考這張圖([出處](https://dh2i.com/kbs/kbs-2961448-understanding-different-nat-types-and-hole-punching/))

![reachability between NAT types](https://raw.githubusercontent.com/KusakabeSi/EtherGuard-VPN/master/example_config/super_mode/EGS06.png)  

還有，就算雙方都是ConeNAT，也不保證100%成功。  
還得看NAT設備的支援情況，詳見[此文](https://bford.info/pub/net/p2pnat/#SECTION00035000000000000000)，裡面3.5章節描述的情況，也無法打洞成功

## Relay node
因為Etherguard的Supernode單純只負責幫忙打洞+計算[Floyd-Warshall](https://zh.wikipedia.org/zh-tw/Floyd-Warshall算法)，並分發運算結果  
而他本身並不參與資料轉發。因此如上章節描述打洞失敗，且沒有任何可達路徑的話，就需要搭建relay node  
基本上任意一個節點有公網ip，就不用擔心沒有路徑可達了。但是還是說明一下

Relay node其實也是一個edge node，只不過被設定成為interface=dummy，不串接任何真實接口  
![EGS07](https://raw.githubusercontent.com/KusakabeSi/EtherGuard-VPN/master/example_config/super_mode/EGS07.png)  
只是在設定時要注意，Supernode地只要設定成Supernode的**外網ip**。  
因為如果用127.0.0.1連接supernode，supernode看到封包的src IP就是127.0.0.1，就會把127.0.0.1分發給`Node_1`和`Node_2`  
`Node_1`和`Node_2`看到`Node_R`的連線地址是`127.0.0.1`，就連不上了

## 從v0.3升級

v0.4和v0.3的通訊格式不相容，所有節點必須一起更新。以下設定有變更:

節點      | 舊設定  | 新設定
----------|:-------|:-----
SuperNode | `PrivKeyV4`, `PrivKeyV6` | `PrivKey`，只需要一把。沿用`PrivKeyV4`的話，公鑰就是原本的`PubKeyV4`
SuperNode | `ListenPort_EdgeAPI`, `RePushConfigInterval`, `HttpPostInterval` | 刪除
EdgeNode  | `PSKey`, `PubKeyV4`, `EndpointV4`, `PubKeyV6`, `EndpointV6` | `Supernodes`列表。IPv4和IPv6的地址不同時使用`Endpoints`
EdgeNode  | `EndpointEdgeAPIUrl` | 刪除
兩者      | `TimeoutCheckInterval` | 刪除

不再需要對外開放SuperNode的HTTP port，只需要UDP。

#### Run example config

在**不同terminal**分別執行以下命令

```bash
./etherguard-go -config example_config/super_mode/EgNet_super.yaml -mode super
./etherguard-go -config example_config/super_mode/EgNet_edge001.yaml -mode edge
./etherguard-go -config example_config/super_mode/EgNet_edge002.yaml -mode edge
```
因為是stdio模式，stdin會讀入VPN網路  
請在其中一個edge視窗中鍵入
```
b1aaaaaaaaaa
```
b1會被轉換成 12byte 的layer 2 header，b是廣播地址`FF:FF:FF:FF:FF:FF`，1是普通地址`AA:BB:CC:DD:EE:01`，aaaaaaaaaa是後面的payload，然後再丟入VPN  
此時應該要能夠在另一個視窗上看見字串b1aaaaaaaaaa。前12byte被轉換回來了

看完本章捷，接下來你就能了解一下[P2P Mode的運作](../p2p_mode/README_zh.md)
