package tpmhpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"hash"
)

var (
	MLKEM512_OID         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	XWING_OID            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}
	MLKEM768ECDHP256_OID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 59}
)

const (
	MLKEM512  = "ML-KEM-512"
	MLKEM768  = "ML-KEM-768"
	MLKEM1024 = "ML-KEM-1024"
	XWING     = "X-WING"
)

//	PrivateKeyInfo ::= SEQUENCE {
//	  version                   Version,
//	  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//	  privateKey                PrivateKey,
//	  attributes           [0]  IMPLICIT Attributes OPTIONAL }
//
// Version ::= INTEGER
// PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
// PrivateKey ::= OCTET STRING
// Attributes ::= SET OF Attribute
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`                            // The actual key data, an OCTET STRING
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"` // Optional attributes
}

//	Attribute ::= SEQUENCE {
//	  attrType OBJECT IDENTIFIER,
//	  attrValues SET OF AttributeValue }
//
// AttributeValue ::= ANY
type Attribute struct {
	Type asn1.ObjectIdentifier
	// This should be a SET OF ANY, but Go's asn1 parser can't handle slices of
	// RawValues. Use value() to get an AnySet of the value.
	RawValue []asn1.RawValue `asn1:"set"`
}

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// // https://www.rfc-editor.org/info/rfc9180/#name-key-encapsulation-mechanism
type dhkemParams struct {
	kemID   uint16
	nSecret uint16
	nEnc    uint16
	nPk     uint16
	nSk     uint16
	auth    bool
	hash    func() hash.Hash
}

func dhkemParamsForCurve(curve ecdh.Curve) (dhkemParams, error) {
	switch curve {
	case ecdh.P256():
		return dhkemParams{kemID: 0x0010, nSecret: 32, nEnc: 65, nPk: 65, nSk: 32, auth: true, hash: sha256.New}, nil
	case ecdh.P384():
		return dhkemParams{kemID: 0x0011, nSecret: 48, nEnc: 97, nPk: 97, nSk: 48, auth: true, hash: sha512.New384}, nil
	case ecdh.P521():
		return dhkemParams{kemID: 0x0012, nSecret: 64, nEnc: 133, nPk: 133, nSk: 66, auth: true, hash: sha512.New}, nil
	default:
		return dhkemParams{}, fmt.Errorf("unsupported ECDH curve: %v", curve)
	}
}

type kemParams struct {
	kemID   uint16
	nSecret uint16
	nEnc    uint16
	nPk     uint16
	nSk     uint16
	auth    bool
	hash    func() hash.Hash
}

/// **************************
// from https://github.com/golang/go/blob/master/src/crypto/hpke/pq.go#L92

type hybridKEM struct {
	id    uint16
	label string
	curve ecdh.Curve

	curveSeedSize    int
	curvePointSize   int
	pqEncapsKeySize  int
	pqCiphertextSize int
}

func hybridKEMByID(id uint16) (*hybridKEM, error) {
	switch id {
	case hpke.MLKEM768P256().ID():
		return mlkem768P256, nil
	case hpke.MLKEM1024P384().ID():
		return mlkem1024P384, nil
	case hpke.MLKEM768X25519().ID():
		return mlkem768X25519, nil
	default:
		return nil, fmt.Errorf("unsupported HybridMLKEM: %d", id)
	}
}

func (kem *hybridKEM) ID() uint16 {
	return kem.id
}

func (kem *hybridKEM) encSize() int {
	return kem.pqCiphertextSize + kem.curvePointSize
}

func (kem *hybridKEM) sharedSecret(ssPQ, ssT, ctT, ekT []byte) []byte {
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssT)
	h.Write(ctT)
	h.Write(ekT)
	h.Write([]byte(kem.label))
	return h.Sum(nil)
}

var mlkem768X25519 = &hybridKEM{
	id: 0x647a,
	label: /**/ `\./` +
		/*   */ `/^\`,
	curve: ecdh.X25519(),

	curveSeedSize:    32,
	curvePointSize:   32,
	pqEncapsKeySize:  mlkem.EncapsulationKeySize768,
	pqCiphertextSize: mlkem.CiphertextSize768,
}

var mlkem768P256 = &hybridKEM{
	id:    0x0050,
	label: "MLKEM768-P256",
	curve: ecdh.P256(),

	curveSeedSize:    32,
	curvePointSize:   65,
	pqEncapsKeySize:  mlkem.EncapsulationKeySize768,
	pqCiphertextSize: mlkem.CiphertextSize768,
}

var mlkem1024P384 = &hybridKEM{
	id:    0x0051,
	label: "MLKEM1024-P384",
	curve: ecdh.P384(),

	curveSeedSize:    48,
	curvePointSize:   97,
	pqEncapsKeySize:  mlkem.EncapsulationKeySize1024,
	pqCiphertextSize: mlkem.CiphertextSize1024,
}

type mlkemKEM struct {
	id             uint16
	ciphertextSize int
}

var mlkem768 = &mlkemKEM{
	id:             0x0041,
	ciphertextSize: mlkem.CiphertextSize768,
}

var mlkem1024 = &mlkemKEM{
	id:             0x0042,
	ciphertextSize: mlkem.CiphertextSize1024,
}

func kemByID(id uint16) (*mlkemKEM, error) {
	switch id {
	case hpke.MLKEM768().ID():
		return mlkem768, nil
	case hpke.MLKEM1024().ID():
		return mlkem1024, nil
	default:
		return nil, fmt.Errorf("unsupported MLKEM: %d", id)
	}
}
