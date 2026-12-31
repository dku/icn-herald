// HERALD demo subscriber: bootstraps via the discovery alias, then follows
// notifications; verifies every state signature and the history chain.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"time"

	herald "github.com/dku/icn-herald/ndn-go"
	"github.com/named-data/ndnd/std/engine"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security/signer"
	enc "github.com/named-data/ndnd/std/encoding"
)

func main() {
	sock := "/tmp/ndn-herald/ndnd.sock"
	baseStr := "/dku/blog/post"
	pubKeyHex := ""
	pubKeyDer := ""
	targetSeq := uint32(0)
	args := os.Args[1:]
	if len(args) > 0 {
		sock = args[0]
	}
	if len(args) > 1 {
		baseStr = args[1]
	}
	if len(args) > 2 {
		pubKeyHex = args[2]
	}
	if len(args) > 3 {
		pubKeyDer = args[3]
	}
	if len(args) > 4 {
		if v, err := strconv.ParseUint(args[4], 10, 32); err == nil {
			targetSeq = uint32(v)
		}
	}

	base, err := enc.NameFromStr(baseStr)
	if err != nil {
		fmt.Println("HERALD-SUB-FAILED: bad dataset prefix", err)
		os.Exit(1)
	}
	prefix := enc.Name{base[0]}
	path := base[1:]

	var pub ed25519.PublicKey
	if pubKeyHex != "" {
		pub, err = hex.DecodeString(pubKeyHex)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			fmt.Println("HERALD-SUB-FAILED: bad publisher public key")
			os.Exit(1)
		}
	}

	app := engine.NewBasicEngine(engine.NewUnixFace(sock))
	if err := app.Start(); err != nil {
		fmt.Println("HERALD-SUB-FAILED: engine start", err)
		os.Exit(1)
	}

	var fakeCert ndn.Data
	if pubKeyDer != "" {
		// Interop mode: the publisher is an ndn-cxx producer (ECDSA). The
		// SPKI DER of its public key acts as a certificate for
		// signer.ValidateData.
		der, err := os.ReadFile(pubKeyDer)
		if err != nil {
			fmt.Println("HERALD-SUB-FAILED: cannot read public key DER", err)
			os.Exit(1)
		}
		certName, _ := enc.NameFromStr(baseStr + "/KEY/interop")
		cert, err := app.Spec().MakeData(certName, &ndn.DataConfig{},
			enc.Wire{der}, signer.NewSha256Signer())
		if err != nil {
			fmt.Println("HERALD-SUB-FAILED: cert construction", err)
			os.Exit(1)
		}
		fakeCert, _, err = app.Spec().ReadData(enc.NewWireView(cert.Wire))
		if err != nil {
			fmt.Println("HERALD-SUB-FAILED: cert parse", err)
			os.Exit(1)
		}
	}

	verify := func(data ndn.Data, sigCovered enc.Wire) bool {
		if pub != nil {
			return ed25519.Verify(pub, sigCovered.Join(), data.Signature().SigValue())
		}
		if pubKeyDer != "" {
			ok, err := signer.ValidateData(data, sigCovered, fakeCert)
			return err == nil && ok
		}
		return false
	}

	done := make(chan uint32, 1)
	consumer := herald.NewConsumer(app, prefix, path, verify, nil)
	consumer.SetUpdateCallback(func(record herald.StateRecord) {
		fmt.Println("HERALD-UPDATE: seq=", record.Seq, "manifest=", record.ManifestName.String())
		if targetSeq > 0 && record.Seq >= targetSeq {
			done <- record.Seq
		}
	})
	if err := consumer.Start(); err != nil {
		fmt.Println("HERALD-SUB-FAILED: handler registration", err)
		os.Exit(1)
	}
	if err := app.RegisterRoute(herald.MakeSyncPrefix(prefix, path)); err != nil {
		fmt.Println("HERALD-SUB-FAILED: route registration", err)
		os.Exit(1)
	}
	fmt.Println("HERALD-SUB-READY")

	if err := consumer.Discover(); err != nil {
		if targetSeq == 0 {
			fmt.Println("HERALD-SUB-FAILED: discovery", err)
			os.Exit(1)
		}
		// Bootstrap only: the producer's route may not be in the FIB yet;
		// notifications can carry the consumer to the target on their own.
		fmt.Println("HERALD-SUB: discovery deferred:", err)
	}
	held := consumer.Held()
	fmt.Println("HERALD-SUB: discovered seq=", held.Seq)

	if targetSeq > 0 {
		select {
		case <-done:
			fmt.Println("HERALD-DONE: seq=", targetSeq)
			os.Exit(0)
		case <-time.After(10 * time.Second):
			fmt.Println("HERALD-SUB-FAILED: target seq not reached")
			os.Exit(1)
		}
	}
	select {} // keep following notifications
}
