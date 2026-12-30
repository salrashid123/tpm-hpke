package tpmhpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	kmshpke "github.com/salrashid123/kms-hpke"
)

// Open directly opens a ciphertext using a TPM-backed KEM key.
func Open(rwr transport.TPM, kemKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info, ciphertext []byte) ([]byte, error) {
	encSize, err := kemEncSize(kem)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected at least %d, got %d", encSize, len(ciphertext))
	}

	enc, ctPart := ciphertext[:encSize], ciphertext[encSize:]
	ctx, err := NewRecipient(rwr, kemKey, kem, kdf, aead, info, enc)
	if err != nil {
		return nil, err
	}
	return ctx.Open(nil, ctPart)
}

// NewRecipient creates an HPKE recipient context using a TPM-backed KEM key.
func NewRecipient(rwr transport.TPM, kemKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte, enc []byte) (*kmshpke.KeyContext, error) {
	if kemKey == nil {
		return nil, fmt.Errorf("kemKey must not be nil")
	}

	encSize, err := kemEncSize(kem)
	if err != nil {
		return nil, err
	}
	if len(enc) != encSize {
		return nil, fmt.Errorf("invalid enc length, expected %d, got %d", encSize, len(enc))
	}

	primaryKey, err := createPrimarySRK(rwr, tpm2.TPMHandle(kemKey.Parent))
	if err != nil {
		return nil, err
	}
	defer flushHandle(rwr, primaryKey.ObjectHandle)

	ss, err := decapsulateWithPrimary(rwr, primaryKey, kemKey, enc)
	if err != nil {
		return nil, err
	}

	return kmshpke.KeyScheduleBase(kem, kdf, aead, ss, info)
}

// OpenHybrid directly opens a hybrid-KEM ciphertext using TPM-backed ML-KEM and ECC keys.
func OpenHybrid(rwr transport.TPM, mlKEMKey *keyfile.TPMKey, ecKEMKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info, ciphertext []byte) ([]byte, error) {
	hk, err := hybridKEMForTPM(kem)
	if err != nil {
		return nil, err
	}
	encSize := hk.encSize()
	if len(ciphertext) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected at least %d, got %d", encSize, len(ciphertext))
	}

	enc, aeadPayload := ciphertext[:encSize], ciphertext[encSize:]
	ctx, err := NewRecipientHybrid(rwr, mlKEMKey, ecKEMKey, kem, kdf, aead, info, enc)
	if err != nil {
		return nil, err
	}
	return ctx.Open(nil, aeadPayload)
}

// NewRecipientHybrid creates an HPKE recipient context using TPM-backed hybrid ML-KEM and ECC keys.
func NewRecipientHybrid(rwr transport.TPM, mlKEMKey *keyfile.TPMKey, ecKEMKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte, enc []byte) (*kmshpke.KeyContext, error) {
	if mlKEMKey == nil || ecKEMKey == nil {
		return nil, fmt.Errorf("mlKEMKey and ecKEMKey must not be nil")
	}

	hk, err := hybridKEMForTPM(kem)
	if err != nil {
		return nil, err
	}
	encSize := hk.encSize()
	if len(enc) != encSize {
		return nil, fmt.Errorf("invalid enc length, expected %d, got %d", encSize, len(enc))
	}

	ctM := enc[:hk.pqCiphertextSize]
	ctX := enc[hk.pqCiphertextSize:encSize]

	primaryKey, err := createPrimarySRK(rwr, tpm2.TPMHandle(mlKEMKey.Parent))
	if err != nil {
		return nil, err
	}
	primaryHandle := primaryKey.ObjectHandle
	defer func() {
		if primaryHandle != 0 {
			flushHandle(rwr, primaryHandle)
		}
	}()

	ssM, err := decapsulateWithPrimary(rwr, primaryKey, mlKEMKey, ctM)
	if err != nil {
		return nil, err
	}

	ecPrimary := primaryKey
	if ecKEMKey.Parent != mlKEMKey.Parent {
		flushHandle(rwr, primaryHandle)
		primaryHandle = 0
		ecPrimary, err = createPrimarySRK(rwr, tpm2.TPMHandle(ecKEMKey.Parent))
		if err != nil {
			return nil, err
		}
		defer flushHandle(rwr, ecPrimary.ObjectHandle)
	}

	ssX, pkX, err := ecdhWithPrimary(rwr, ecPrimary, ecKEMKey, hk.curve, ctX)
	if err != nil {
		return nil, err
	}

	ss := hk.sharedSecret(ssM, ssX, ctX, pkX)
	return kmshpke.KeyScheduleBase(kem, kdf, aead, ss, info)
}

func kemEncSize(kem hpke.KEM) (int, error) {
	if kem == nil {
		return 0, fmt.Errorf("kem must not be nil")
	}
	if ml, err := kemByID(kem.ID()); err == nil {
		return ml.ciphertextSize, nil
	}

	var curve ecdh.Curve
	switch kem.ID() {
	case hpke.DHKEM(ecdh.P256()).ID():
		curve = ecdh.P256()
	case hpke.DHKEM(ecdh.P384()).ID():
		curve = ecdh.P384()
	case hpke.DHKEM(ecdh.P521()).ID():
		curve = ecdh.P521()
	default:
		return 0, fmt.Errorf("unsupported KEM %d", kem.ID())
	}

	cp, err := dhkemParamsForCurve(curve)
	if err != nil {
		return 0, err
	}
	if cp.kemID != kem.ID() {
		return 0, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
	}
	return int(cp.nEnc), nil
}

func hybridKEMForTPM(kem hpke.KEM) (*hybridKEM, error) {
	if kem == nil {
		return nil, fmt.Errorf("kem must not be nil")
	}
	switch kem.ID() {
	case hpke.MLKEM768P256().ID():
		return hybridKEMByID(kem.ID())
	case hpke.MLKEM1024P384().ID():
		return hybridKEMByID(kem.ID())
	default:
		return nil, fmt.Errorf("unsupported KEM %d", kem.ID())
	}
}

func flushHandle(rwr transport.TPM, handle tpm2.TPMHandle) {
	flush := tpm2.FlushContext{FlushHandle: handle}
	_, _ = flush.Execute(rwr)
}

func createPrimarySRK(rwr transport.TPM, parent tpm2.TPMHandle) (*tpm2.CreatePrimaryResponse, error) {
	if rwr == nil {
		return nil, fmt.Errorf("TPM transport must not be nil")
	}
	return tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: parent,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(keyfile.ECCSRK_H2_Template),
	}.Execute(rwr)
}

func loadTPMKey(rwr transport.TPM, primary *tpm2.CreatePrimaryResponse, key *keyfile.TPMKey) (*tpm2.LoadResponse, error) {
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: primary.ObjectHandle,
			Name:   tpm2.TPM2BName(primary.Name),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic:  key.Pubkey,
		InPrivate: key.Privkey,
	}.Execute(rwr)
	if err != nil {
		return nil, fmt.Errorf("failed to load key into TPM: %w", err)
	}
	return loaded, nil
}

func decapsulateWithPrimary(rwr transport.TPM, primary *tpm2.CreatePrimaryResponse, key *keyfile.TPMKey, ct []byte) ([]byte, error) {
	loadedKey, err := loadTPMKey(rwr, primary, key)
	if err != nil {
		return nil, err
	}
	defer flushHandle(rwr, loadedKey.ObjectHandle)

	resp, err := tpm2.Decapsulate{
		KeyHandle: tpm2.NamedHandle{
			Handle: loadedKey.ObjectHandle,
			Name:   loadedKey.Name,
		},
		CipherText: tpm2.TPM2BKEMCipherText{
			Buffer: ct,
		},
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}
	return resp.SharedSecret.Buffer, nil
}

func ecdhWithPrimary(rwr transport.TPM, primary *tpm2.CreatePrimaryResponse, key *keyfile.TPMKey, curve ecdh.Curve, peerPub []byte) ([]byte, []byte, error) {
	peerPubKey, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid peer public key bytes: %w", err)
	}

	peerPubBytes := peerPubKey.Bytes()
	if len(peerPubBytes) < 3 || peerPubBytes[0] != 0x04 || (len(peerPubBytes)-1)%2 != 0 {
		return nil, nil, fmt.Errorf("unexpected uncompressed ECC public key format (len=%d)", len(peerPubBytes))
	}
	coordSize := (len(peerPubBytes) - 1) / 2

	ecdhKey, err := loadTPMKey(rwr, primary, key)
	if err != nil {
		return nil, nil, err
	}
	defer flushHandle(rwr, ecdhKey.ObjectHandle)

	rp, err := tpm2.ReadPublic{
		ObjectHandle: ecdhKey.ObjectHandle,
	}.Execute(rwr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read TPM public key: %w", err)
	}

	dhPub, err := rp.OutPublic.Contents()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode TPM public key: %w", err)
	}

	ecDetail, err := dhPub.Parameters.ECCDetail()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get ECC parameters: %w", err)
	}

	eccUnique, err := dhPub.Unique.ECC()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to extract ECC point: %w", err)
	}

	ecdhPubKey, err := tpm2.ECDHPub(ecDetail, eccUnique)
	if err != nil {
		return nil, nil, fmt.Errorf("tpm2.ECDHPub failed: %w", err)
	}
	if ecdhPubKey.Curve() != curve {
		return nil, nil, fmt.Errorf("TPM ECC key curve mismatch: got %v, expected %v", ecdhPubKey.Curve(), curve)
	}

	zGenRsp, err := tpm2.ECDHZGen{
		KeyHandle: tpm2.NamedHandle{
			Handle: ecdhKey.ObjectHandle,
			Name:   ecdhKey.Name,
		},
		InPoint: tpm2.New2B(tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: peerPubBytes[1 : 1+coordSize]},
			Y: tpm2.TPM2BECCParameter{Buffer: peerPubBytes[1+coordSize:]},
		}),
	}.Execute(rwr)
	if err != nil {
		return nil, nil, fmt.Errorf("ECDHZGen failed: %w", err)
	}

	outPoint, err := zGenRsp.OutPoint.Contents()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read ECDHZGen OutPoint: %w", err)
	}

	return outPoint.X.Buffer, ecdhPubKey.Bytes(), nil
}
