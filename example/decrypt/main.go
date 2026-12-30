package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"os"
	"slices"

	"flag"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
	tpmhpke "github.com/salrashid123/tpm-hpke"
)

var (
	privkey = flag.String("privkey", "certs/private.pem", "Private Key")
	pubkey  = flag.String("pubkey", "certs/public.pem", "Public PEM Key")
	keytype = flag.String("keytype", "ml768", "kem type ml768 ml1024 p256 p348 p521")
	tpmPath = flag.String("tpm-path", "127.0.0.1:2321", "Create: Path to the TPM device (character device or a Unix socket).")
)
var TPMDEVICES = []string{"/dev/tpm0", "/dev/tpmrm0"}

func OpenTPM(path string) (io.ReadWriteCloser, error) {
	if slices.Contains(TPMDEVICES, path) {
		return tpmutil.OpenTPM(path)
	} else {
		return net.Dial("tcp", path)
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	flag.Parse()

	rwc, err := OpenTPM(*tpmPath)
	if err != nil {
		return fmt.Errorf("can't open TPM %q: %v", *tpmPath, err)
	}
	defer func() {
		if err := rwc.Close(); err != nil {
			fmt.Errorf("can't close TPM %q: %v", *tpmPath, err)
		}
	}()
	rwr := transport.FromReadWriter(rwc)

	// ************************************
	pemBytes, err := os.ReadFile(*pubkey)
	if err != nil {
		return err
	}

	// or get it from the PEM
	puBlock, rest := pem.Decode(pemBytes)
	if len(rest) != 0 {
		return err
	}

	pubAny, err := x509.ParsePKIXPublicKey(puBlock.Bytes)
	if err != nil {
		return err
	}

	var kem hpke.KEM
	var hpkePubKey hpke.PublicKey
	switch *keytype {
	case "ml768":
		kem = hpke.MLKEM768()
		encapKey, ok := pubAny.(crypto.Encapsulator)
		if !ok {
			return fmt.Errorf("unsupported public key type %T: not an ML-KEM encapsulator", pubAny)
		}
		hpkePubKey, err = hpke.NewMLKEMPublicKey(encapKey)
		if err != nil {
			panic(err)
		}
	case "ml1024":
		kem = hpke.MLKEM1024()
		encapKey, ok := pubAny.(crypto.Encapsulator)
		if !ok {
			return fmt.Errorf("unsupported public key type %T: not an ML-KEM encapsulator", pubAny)
		}
		hpkePubKey, err = hpke.NewMLKEMPublicKey(encapKey)
		if err != nil {
			return err
		}

	case "p256":
		kem = hpke.DHKEM(ecdh.P256())
		ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("key is not an ECDSA/EC public key")
		}

		ecdhPub, err := ecdsaPub.ECDH()
		if err != nil {
			return err
		}

		hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
		if err != nil {
			return err
		}

	case "p348":
		kem = hpke.DHKEM(ecdh.P384())

		ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("key is not an ECDSA/EC public key")
		}

		ecdhPub, err := ecdsaPub.ECDH()
		if err != nil {
			return err
		}

		hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
		if err != nil {
			return err
		}
	case "p521":
		kem = hpke.DHKEM(ecdh.P521())
		ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("key is not an ECDSA/EC public key")
		}

		ecdhPub, err := ecdsaPub.ECDH()
		if err != nil {
			return err
		}

		hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported kem size %s", *keytype)
	}

	kdf, aead := hpke.HKDFSHA256(), hpke.AES256GCM()

	info := []byte("app-context")
	msg := []byte("secret payload")

	ciphertext, err := hpke.Seal(hpkePubKey, kdf, aead, info, msg)
	if err != nil {
		return err
	}
	fmt.Printf("ciphertext: %s\n", hex.EncodeToString(ciphertext))

	// ***************************************************

	privBYtes, err := os.ReadFile(*privkey)
	if err != nil {
		return err
	}

	kf, err := keyfile.Decode(privBYtes)
	if err != nil {
		return err
	}

	plaintext, err := tpmhpke.Open(rwr, kf, kem, kdf, aead, info, ciphertext)
	if err != nil {
		return err
	}

	fmt.Printf("plaintext: %s\n", string(plaintext))

	// Test with sender, recipient and AAD

	aad := []byte("myaad")

	enc, sender, err := hpke.NewSender(hpkePubKey, kdf, aead, info)
	if err != nil {
		return fmt.Errorf("error creating sender: %v", err)
	}

	sciphertext, err := sender.Seal(aad, msg)
	if err != nil {
		return fmt.Errorf("error sealing with sender: %v", err)
	}

	rdec, err := tpmhpke.NewRecipient(rwr, kf, kem, kdf, aead, info, enc)
	if err != nil {
		return fmt.Errorf("error getting recipient: %v", err)
	}

	dec, err := rdec.Open(aad, sciphertext)
	if err != nil {
		return fmt.Errorf("error opening with recipient: %v", err)
	}
	fmt.Printf("PlainText as recipient: %s\n", string(dec))

	return nil
}
