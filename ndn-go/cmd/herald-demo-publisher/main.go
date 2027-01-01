// HERALD browser-lab publisher: drives three datasets for the lab page.
//
//   /dku/herald/lab     public: ordinary releases (manifest names)
//   /dku/herald/secret  CONFIDENTIAL: the record beyond ver+flags is
//                       AES-256-GCM encrypted under a demo key (nonce and
//                       AAD derived from the state name); signatures and
//                       chain digests still cover the stored payload
//   /dku/herald/poison  public, but every state from seq 3 on carries a
//                       WRONG predecessor digest (properly signed): a
//                       lying publisher. Subscribers must reject seq 3
//                       and everything after it on the chain check.
//
// Milestones: HERALD-DEMO-READY, HERALD-DEMO-LABKEY: <hex>,
// HERALD-DEMO-SECRETKEY: <hex>. The lab page is pointed at all three.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	herald "github.com/dku/icn-herald/ndn-go"
	"github.com/named-data/ndnd/std/engine"
	"github.com/named-data/ndnd/std/security/signer"
	enc "github.com/named-data/ndnd/std/encoding"
)

func die(format string, args ...any) {
	fmt.Println("HERALD-DEMO-FAILED:", fmt.Sprintf(format, args...))
	os.Exit(1)
}

func main() {
	sock := flag.String("sock", "/tmp/ndn-herald-browser/ndnd.sock", "ndnd unix socket")
	count := flag.Int("count", 0, "releases per dataset (0 = publish forever)")
	intervalMs := flag.Int("interval", 2500, "milliseconds between releases")
	poison := flag.Bool("poison", true, "publish the poison dataset")
	flag.Parse()

	// Ed25519 key for the public datasets (printed for the lab URL).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		die("key generation: %v", err)
	}
	keyName, _ := enc.NameFromStr("/dku/herald/KEY/lab")
	labSigner := signer.NewEd25519Signer(keyName, priv)

	// Demo key for the confidential dataset (printed for the lab URL).
	secretKey := make([]byte, 32)
	if _, err := rand.Read(secretKey); err != nil {
		die("secret key generation: %v", err)
	}

	app := engine.NewBasicEngine(engine.NewUnixFace(*sock))
	if err := app.Start(); err != nil {
		die("engine start: %v", err)
	}

	newProducer := func(base string, group string, epoch uint32) (*herald.Producer, error) {
		b, _ := enc.NameFromStr(base)
		p := herald.NewProducer(app, enc.Name{b[0]}, b[1:], labSigner, group, epoch)
		if err := p.Start(); err != nil {
			return nil, err
		}
		if err := app.RegisterRoute(herald.MakeSyncPrefix(enc.Name{b[0]}, b[1:])); err != nil {
			return nil, err
		}
		return p, nil
	}

	lab, err := newProducer("/dku/herald/lab", "lab", 1)
	if err != nil {
		die("lab producer: %v", err)
	}
	secret, err := newProducer("/dku/herald/secret", "secret", 1)
	if err != nil {
		die("secret producer: %v", err)
	}

	// Confidential hook: AES-256-GCM over the record beyond ver+flags.
	// Nonce and AAD derive from the state name so the browser can
	// reconstruct them without extra state.
	block, _ := aes.NewCipher(secretKey)
	gcm, _ := cipher.NewGCM(block)
	secret.SetConfidential(func(record []byte, stateName enc.Name) ([]byte, error) {
		stateWire := stateName.Bytes()
		sum := sha256.Sum256(stateWire)
		nonce := sum[:12]
		sealed := gcm.Seal(nil, nonce, record[2:], stateWire)
		out := make([]byte, 0, 2+len(sealed))
		out = append(out, record[0], record[1]) // ver+flags cleartext
		out = append(out, sealed...)
		return out, nil
	})

	var poisonPub *herald.Producer
	if *poison {
		poisonPub, err = newProducer("/dku/herald/poison", "poison", 1)
		if err != nil {
			die("poison producer: %v", err)
		}
	}

	fmt.Println("HERALD-DEMO-LABKEY:", hex.EncodeToString(pub))
	fmt.Println("HERALD-DEMO-SECRETKEY:", hex.EncodeToString(secretKey))
	fmt.Println("HERALD-DEMO-READY")

	for seq := 1; *count <= 0 || seq <= *count; seq++ {
		manifest := func(ds string) enc.Name {
			name, _ := enc.NameFromStr(fmt.Sprintf("%s/v=rel%d/manifest", ds, seq))
			return name
		}
		if _, err := lab.PublishRelease(manifest("/dku/herald/lab")); err != nil {
			die("lab publish: %v", err)
		}
		if _, err := secret.PublishRelease(manifest("/dku/herald/secret")); err != nil {
			die("secret publish: %v", err)
		}
		if *poison && poisonPub != nil {
			if seq == 3 {
				// From seq 3 on the publisher lies: sign a record whose
				// predecessor digest is wrong. The signature verifies;
				// the chain check must reject it and everything after.
				poisonPub.PoisonNextRelease()
			}
			if _, err := poisonPub.PublishRelease(manifest("/dku/herald/poison")); err != nil {
				die("poison publish: %v", err)
			}
		}
		fmt.Printf("HERALD-DEMO: released seq= %d\n", seq)
		time.Sleep(time.Duration(*intervalMs) * time.Millisecond)
	}

	select {} // keep serving discovery and state fetches
}
