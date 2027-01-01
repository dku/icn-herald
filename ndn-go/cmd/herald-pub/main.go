// HERALD demo publisher: signs one state record per release, serves the
// discovery alias and state objects, and announces each release with a
// one-way notification.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"time"

	herald "github.com/dku/icn-herald/ndn-go"
	"github.com/named-data/ndnd/std/engine"
	"github.com/named-data/ndnd/std/security/signer"
	enc "github.com/named-data/ndnd/std/encoding"
)

func main() {
	sock := "/tmp/ndn-herald/ndnd.sock"
	baseStr := "/dku/blog/post"
	group := "demo"
	epoch := uint32(1)
	count := 3
	intervalMs := 300
	args := os.Args[1:]
	if len(args) > 0 {
		sock = args[0]
	}
	if len(args) > 1 {
		baseStr = args[1]
	}
	if len(args) > 2 {
		group = args[2]
	}
	if len(args) > 3 {
		if v, err := strconv.ParseUint(args[3], 10, 32); err == nil {
			epoch = uint32(v)
		}
	}
	if len(args) > 4 {
		if v, err := strconv.Atoi(args[4]); err == nil && v > 0 {
			count = v
		}
	}
	if len(args) > 5 {
		if v, err := strconv.Atoi(args[5]); err == nil && v > 0 {
			intervalMs = v
		}
	}

	base, err := enc.NameFromStr(baseStr)
	if err != nil {
		fmt.Println("HERALD-PUB-FAILED: bad dataset prefix", err)
		os.Exit(1)
	}
	prefix := enc.Name{base[0]}
	path := base[1:]

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Println("HERALD-PUB-FAILED: key generation", err)
		os.Exit(1)
	}
	pubDER, _ := priv.Public().(ed25519.PublicKey)
	keyName, _ := enc.NameFromStr(baseStr + "/KEY/herald-demo")
	pubSigner := signer.NewEd25519Signer(keyName, priv)

	app := engine.NewBasicEngine(engine.NewUnixFace(sock))
	if err := app.Start(); err != nil {
		fmt.Println("HERALD-PUB-FAILED: engine start", err)
		os.Exit(1)
	}

	producer := herald.NewProducer(app, prefix, path, pubSigner, group, epoch)
	if err := producer.Start(); err != nil {
		fmt.Println("HERALD-PUB-FAILED: handler registration", err)
		os.Exit(1)
	}
	if err := app.RegisterRoute(herald.MakeSyncPrefix(prefix, path)); err != nil {
		fmt.Println("HERALD-PUB-FAILED: route registration", err)
		os.Exit(1)
	}
	fmt.Println("HERALD-PUB-PUBKEY:", hex.EncodeToString(pubDER))
	fmt.Println("HERALD-PUB-READY")

	for seq := 1; seq <= count; seq++ {
		manifest := base.Append(
			enc.Component{Typ: enc.TypeGenericNameComponent,
				Val: []byte("v=rel" + strconv.Itoa(seq))},
			enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte("manifest")},
		)
		_, err := producer.PublishRelease(manifest)
		if err != nil {
			fmt.Println("HERALD-PUB-FAILED: publish", err)
			os.Exit(1)
		}
		fmt.Println("HERALD-PUB: released seq=", seq,
			"state=", baseStr+"/_sync/v="+strconv.Itoa(seq))
		time.Sleep(time.Duration(intervalMs) * time.Millisecond)
	}

	select {} // keep serving discovery and state fetches
}
