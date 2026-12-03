module github.com/KarpelesLab/ultimate2026/go

go 1.26.5

require (
	github.com/ProtonMail/go-crypto v1.3.0
	github.com/btcsuite/btcd/btcec/v2 v2.3.4
	github.com/cloudflare/circl v1.6.5
	github.com/dgryski/go-camellia v0.0.0-20191119043421-69a8a13fb23d
	github.com/emmansun/gmsm v0.45.4
	github.com/zeebo/blake3 v0.2.4
	go.cypherpunks.ru/gogost/v5 v5.14.1
	golang.org/x/crypto v0.59.0
)

require (
	github.com/btcsuite/btcd/chaincfg/chainhash v1.0.1 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.0.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.0.1 // indirect
	github.com/klauspost/cpuid/v2 v2.0.12 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace go.cypherpunks.ru/gogost/v5 => github.com/pedroalbanese/gogost/v5 v5.14.1
