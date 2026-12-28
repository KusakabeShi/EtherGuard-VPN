module github.com/KusakabeSi/EtherGuard-VPN

go 1.26.5

require (
	filippo.io/edwards25519 v1.2.0
	github.com/KusakabeSi/go-cache v0.1.2
	github.com/beevik/ntp v1.5.0
	github.com/golang-jwt/jwt v3.2.2+incompatible
	github.com/google/gopacket v1.1.19
	github.com/google/shlex v0.0.0-20191202100458-e7afc7fbc510
	github.com/sirupsen/logrus v1.9.4
	github.com/songgao/water v0.0.0-20200317203138-2b4b6d7c09d8
	go.fd.io/govpp v0.13.0
	go.fd.io/govpp/extras v0.6.1-0.20241115131743-4ccd4339c942
	golang.org/x/crypto v0.54.0
	golang.org/x/sys v0.47.0
	gopkg.in/yaml.v2 v2.4.0
)

require golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect

require (
	github.com/KusakabeSi/go-ordered-map v0.3.0 // indirect
	github.com/fsnotify/fsnotify v1.10.1 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/lunixbochs/struc v0.0.0-20241101090106-8d528fa2c543 // indirect
	golang.org/x/net v0.57.0 // indirect
	golang.zx2c4.com/wireguard v0.0.0
)

replace golang.zx2c4.com/wireguard => ./wireguard-go
