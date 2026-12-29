# Etherguard
[English](README.md) | [中文](#)

## P2P Mode
此模式是受到[tinc](https://github.com/gsliepen/tinc)的啟發，只有EdgeNode，沒有SuperNode  
每個節點只需要認識網路中任何一個節點，就會自動找到其他節點並嘗試直連  
路由的運作方式類似 [OSPF](https://zh.wikipedia.org/zh-tw/开放式最短路径优先)：每個節點都有同一份連線狀態資料庫，各自計算出相同的轉發表

## Quick Start
首先，按照需求修改`genp2p.yaml`

```yaml
Config output dir: /tmp/eg_gen_p2p       # 設定檔輸出位置
Enable generated config overwrite: false # 檔輸設定檔允許overwrite
Add NodeID to the interface name: false  # 生成的config的interface name是否包含NodeID
ConfigTemplate for edge node: ""         # 設定檔Template
Network name: "EgNet"
Edge Node:
  MacAddress prefix: ""                 # 留空隨機產生
  IPv4 range: 192.168.76.0/24           # 順帶一提，IP的部分可以直接省略沒關係  
  IPv6 range: fd95:71cb:a3df:e586::/64  # 這個欄位唯一的目的只是在啟動以後，調用ip命令，幫tap接口加個ip  
  IPv6 LL range: fe80::a3df:0/112       # 和VPN本身運作完全無關  
Edge Nodes:                             # 所有的節點相關設定
  1:
    Endpoint(optional): ""
  2:
    Endpoint(optional): ""
  3:
    Endpoint(optional): 127.0.0.1:3003
  4:
    Endpoint(optional): 127.0.0.1:3004
  5:
    Endpoint(optional): ""
  6:
    Endpoint(optional): ""
```
接著執行這個，就會生成所需設定檔了。
```
./etherguard-go -mode gencfg -cfgmode p2p -config example_config/p2p_mode/genp2p.yaml
```

把這些設定檔部署去對應節點，然後再執行  
```
./etherguard-go -config [設定檔位置] -mode edge
```
就可以了

確認運作以後，可以關閉不必要的log增加性能

## Documentation

P2P Mode的[範例配置檔](./)的說明文件

### 運作方式

所有訊息都是`LinkState`控制封包，只在直連的鄰居之間傳送，不會被轉發

1. **Hello**：每隔`SendPingInterval`向鄰居發送一次，對方立刻回覆。用來測量兩個方向的延遲，以及確認鄰居還活著。超過`PeerAliveTimeout`沒回覆，就視為斷線
2. **連線狀態**：每個節點發布自己的鄰居、延遲，以及鄰居的公鑰和Endpoint。除非啟用`SkipLocalIP`，也會發布自己的本地地址。內容帶有序號，並由節點的私鑰簽章，其他節點只能轉傳，不能竄改
3. **可靠傳遞**：更新會逐一轉傳給鄰居，沒收到確認就重送。Hello同時帶有資料庫的雜湊值，若和鄰居不同，就互相補齊缺少的部分
4. **計算路由**：每個節點用同一份資料，執行同樣的[Floyd-Warshall演算法](https://zh.wikipedia.org/zh-tw/Floyd-Warshall算法)，得到相同的轉發表。只有雙方都承認的連線才會使用
5. **互相連線**：從連線狀態得知其他節點的公鑰和Endpoint之後，就會嘗試直連。無法直連時由其他節點轉發

### 單向延遲與時鐘

延遲是單向的：收到的時間減去對方送出的時間。節點的時鐘不需要準確，因為固定的誤差會互相抵銷

節點`i`的時鐘誤差為`o(i)`，則從`i`到`j`測得的值是 `延遲 + o(j) - o(i)`  
把一條路徑上的值加起來，中間節點的誤差全部消去，只剩下 `總延遲 + o(終點) - o(起點)`  
起點和終點相同的所有路徑，都多了同一個常數，所以最短路徑不變。測得的值可以是負數

在P2P模式中，這個性質有兩個條件：
* 所有節點使用同一份資料。這由上述的可靠傳遞來保證
* 所有測量值對應到同樣的誤差。時鐘若會飄移，新舊資料的誤差就不同。因此變化超過`JitterTolerance`就會重新發布

所以P2P模式不需要NTP。`UseNTP`開啟時，時鐘會緩慢修正，不會跳動

### 信任模式

`TrustMode`     | 說明
----------------|:-----
`any_joined`    | 預設值。只要和任一節點建立連線關係，公鑰就會公布到全網，所有節點都會嘗試和它直連
`listed_only`   | 只和設定檔`Peers`裡面的節點直連。不在列表內的節點仍會出現在路由中，可以經由列表內的節點轉發<br>來自列表外節點的流量預設會丟棄，除非開啟`AcceptUnlisted`

每個節點各自決定自己的信任模式  
`listed_only`是由本機檢查來源的NodeID。封包在每一段都會解密再加密，所以仍需信任列表內的節點不會偽造來源

### 版本

中版本必須相同，小版本可以不同。例如`v0.4.0`和`v0.4.3`可以互通，但不能和`v0.5.0`互通

### 多個 ISP

`Uplinks`和`Endpoints`的設定方式和[Static Mode](../static_mode/README_zh.md)相同。其他節點的各個ISP的地址會自動得知

### EdgeNode Config Parameter

<a name="P2P"></a>P2P      | Description
------------------------|:-----
UseP2P                  | 是否啟用P2P模式
TrustMode               | `any_joined`或`listed_only`，見[信任模式](#信任模式)
AcceptUnlisted          | `listed_only`時，是否接受列表外節點的流量
SkipLocalIP             | 不發布自己的本地地址，也不使用其他節點的本地地址<br>同一個內網的節點要靠它直連。只設定了IPv4 Endpoint時，也要靠它找到IPv6。整個VPN的節點都看得到這些地址
[GraphRecalculateSetting](../super_mode/README_zh.md#GraphRecalculateSetting) | 路由計算的參數，見下表

P2P模式下，這些參數的意義如下：

參數                      | Description
--------------------------|:-----
SendPingInterval          | 發送Hello的間格(秒)
PeerAliveTimeout          | 鄰居多久沒回覆，就視為斷線(秒)
AdditionalCost            | 經過本節點轉發的額外成本(ms)
DampingFilterRadius       | 延遲取最近`2n+1`次測量的中位數
SaveNewPeers              | 把找到的節點和地址寫入設定檔
JitterTolerance           | 延遲變化超過這個值才重新發布(ms)
JitterToleranceMultiplier | 額外容許的變化。例如1.1代表再容許RTT的10%
RecalculateCoolDown       | 因延遲變化而重新發布的最短間格(秒)。連線中斷或恢復則立刻發布
ManualLatency             | 手動指定從本節點出發的延遲(ms)

#### Run example config

在**不同terminal**分別執行以下命令

```
./etherguard-go -config example_config/p2p_mode/EgNet_edge1.yaml -mode edge
./etherguard-go -config example_config/p2p_mode/EgNet_edge2.yaml -mode edge
./etherguard-go -config example_config/p2p_mode/EgNet_edge3.yaml -mode edge
./etherguard-go -config example_config/p2p_mode/EgNet_edge4.yaml -mode edge
./etherguard-go -config example_config/p2p_mode/EgNet_edge5.yaml -mode edge
./etherguard-go -config example_config/p2p_mode/EgNet_edge6.yaml -mode edge
```

因為本範例配置是stdio的kbdbg模式，stdin會讀入VPN網路  
請在其中一個edge視窗中鍵入
```
b1message
```
因為`L2HeaderMode`是`kbdbg`，所以b1會被轉換成 12byte 的layer 2 header，b是廣播地址`FF:FF:FF:FF:FF:FF`，1是普通地址`AA:BB:CC:DD:EE:01`，message是後面的payload，然後再丟入VPN  
此時應該要能夠在另一個視窗上看見字串b1message。前12byte被轉換回來了

## Note
P2P模式下，PSK是禁用的。因為n個節點有n(n-1)/2的連線，每個連線都要使用不同PSK  
又不像static mode提前設好，peer數固定不再變動  
也不像super mode，有中心伺服器統一分發
每對peer要協商出一個PSK有難度，因此我設定禁用PSK了，只用wireguard原本的加密系統
