package tpmhpke

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"net"
	"os"
	"testing"

	keyfile "github.com/foxboron/go-tpm-keyfiles"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
	"github.com/stretchr/testify/require"
)

const (
	swTPMPath = "127.0.0.1:2321"
)

var ()

func openTPM(path string) (io.ReadWriteCloser, error) {
	// first check if we're dealing with a device.  If not, try a socket
	_, err := os.Stat(path)
	if err == nil {
		return tpmutil.OpenTPM(path)
	}
	return net.Dial("tcp", path)
}

func TestHybridKEM(t *testing.T) {

	tests := []struct {
		name      string
		mlkeytype string
		dhkeytype string
	}{
		{"test_mlkem768_dh_p256", "mlkem768", "p256"},
	}

	rwc, err := openTPM(swTPMPath)
	require.NoError(t, err)
	defer rwc.Close()
	rwr := transport.FromReadWriter(rwc)

	cmdPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(keyfile.ECCSRK_H2_Template),
	}
	primaryKey, err := cmdPrimary.Execute(rwr)
	require.NoError(t, err)

	defer func() {
		flushContextCmd := tpm2.FlushContext{
			FlushHandle: primaryKey.ObjectHandle,
		}
		_, _ = flushContextCmd.Execute(rwr)
	}()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			var hashAlg tpm2.TPMIAlgHash

			var curveID tpm2.TPMIECCCurve
			switch tc.dhkeytype {
			case "p256":
				curveID = tpm2.TPMECCNistP256
				hashAlg = tpm2.TPMAlgSHA256
			case "p521":
				curveID = tpm2.TPMECCNistP521
				hashAlg = tpm2.TPMAlgSHA512
			default:
				t.Errorf("unsupported keytype %s", tc.dhkeytype)
			}
			dhkeyTemplate := tpm2.TPMTPublic{
				Type:    tpm2.TPMAlgECC,
				NameAlg: tpm2.TPMAlgSHA256,
				ObjectAttributes: tpm2.TPMAObject{
					FixedTPM:            true,
					FixedParent:         true,
					SensitiveDataOrigin: true,
					UserWithAuth:        true,
					Decrypt:             true,
				},
				Parameters: tpm2.NewTPMUPublicParms(
					tpm2.TPMAlgECC,
					&tpm2.TPMSECCParms{
						CurveID: curveID,
						Symmetric: tpm2.TPMTSymDefObject{
							Algorithm: tpm2.TPMAlgNull,
						},
						Scheme: tpm2.TPMTECCScheme{
							Scheme: tpm2.TPMAlgECDH,
							Details: tpm2.NewTPMUAsymScheme(
								tpm2.TPMAlgECDH,
								&tpm2.TPMSKeySchemeECDH{
									HashAlg: hashAlg,
								},
							),
						},
						KDF: tpm2.TPMTKDFScheme{
							Scheme:  tpm2.TPMAlgHKDF,
							Details: tpm2.NewTPMUKDFScheme(tpm2.TPMAlgHKDF, &tpm2.TPMSKDFSchemeHKDF{HashAlg: hashAlg}),
						},
					},
				),
			}

			dhkemResponse, err := tpm2.Create{
				ParentHandle: tpm2.AuthHandle{
					Handle: primaryKey.ObjectHandle,
					Name:   primaryKey.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				InPublic: tpm2.New2B(dhkeyTemplate),
			}.Execute(rwr)
			require.NoError(t, err)

			dhKey, err := tpm2.Load{
				ParentHandle: tpm2.NamedHandle{
					Handle: primaryKey.ObjectHandle,
					Name:   primaryKey.Name,
				},
				InPrivate: dhkemResponse.OutPrivate,
				InPublic:  dhkemResponse.OutPublic,
			}.Execute(rwr)
			require.NoError(t, err)
			defer func() {
				flushContextCmd := tpm2.FlushContext{
					FlushHandle: dhKey.ObjectHandle,
				}
				_, err = flushContextCmd.Execute(rwr)
			}()

			// ******************************************
			rp, err := tpm2.ReadPublic{
				ObjectHandle: dhKey.ObjectHandle,
			}.Execute(rwr)
			require.NoError(t, err)

			dhPub, err := rp.OutPublic.Contents()
			require.NoError(t, err)
			ecDetail, err := dhPub.Parameters.ECCDetail()
			require.NoError(t, err)

			eccUnique, err := dhPub.Unique.ECC()
			require.NoError(t, err)
			ecdhPubKey, err := tpm2.ECDHPub(ecDetail, eccUnique)
			require.NoError(t, err)
			// dhPEMBytes, err := x509.MarshalPKIXPublicKey(ecdhPubKey)
			// require.NoError(t, err)

			dhkf := keyfile.NewTPMKey(
				keyfile.OIDLoadableKey,
				dhkemResponse.OutPublic,
				dhkemResponse.OutPrivate,
				keyfile.WithParent(tpm2.TPMHandle(uint(tpm2.TPMRHOwner.HandleValue()))))

			var dkprivateBuf bytes.Buffer
			err = keyfile.Encode(&dkprivateBuf, dhkf)
			require.NoError(t, err)

			//t.Logf("DH PrivateKey \n%s\n", dkprivateBuf.Bytes())

			flushContextCmd := tpm2.FlushContext{
				FlushHandle: dhKey.ObjectHandle,
			}
			_, err = flushContextCmd.Execute(rwr)

			// dhPubPEM := pem.EncodeToMemory(
			// 	&pem.Block{
			// 		Type:  "PUBLIC KEY",
			// 		Bytes: dhPEMBytes,
			// 	},
			// )

			//t.Logf("DH Public Key \n%s\n", dhPubPEM)

			// create the MLKEM key

			mlkemkeyTemplate := tpm2.TPMTPublic{
				Type:    tpm2.TPMAlgMLKEM,
				NameAlg: tpm2.TPMAlgSHA256,
				ObjectAttributes: tpm2.TPMAObject{
					FixedTPM:            true,
					FixedParent:         true,
					SensitiveDataOrigin: true,
					UserWithAuth:        true,
					Decrypt:             true,
				},
				AuthPolicy: tpm2.TPM2BDigest{},
				Parameters: tpm2.NewTPMUPublicParms(
					tpm2.TPMAlgMLKEM,
					&tpm2.TPMSMLKEMParms{
						ParameterSet: tpm2.TPMIMLKEMParam(tpm2.TPMMLKEM768),
					},
				),
			}

			mlkemResponse, err := tpm2.Create{
				ParentHandle: tpm2.AuthHandle{
					Handle: primaryKey.ObjectHandle,
					Name:   primaryKey.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				InPublic: tpm2.New2B(mlkemkeyTemplate),
			}.Execute(rwr)
			require.NoError(t, err)

			mlKey, err := tpm2.Load{
				ParentHandle: tpm2.NamedHandle{
					Handle: primaryKey.ObjectHandle,
					Name:   primaryKey.Name,
				},
				InPrivate: mlkemResponse.OutPrivate,
				InPublic:  mlkemResponse.OutPublic,
			}.Execute(rwr)
			require.NoError(t, err)

			defer func() {
				flushContextCmd := tpm2.FlushContext{
					FlushHandle: mlKey.ObjectHandle,
				}
				_, err = flushContextCmd.Execute(rwr)
			}()

			// ******************************************
			mlPub, err := tpm2.ReadPublic{
				ObjectHandle: mlKey.ObjectHandle,
			}.Execute(rwr)
			require.NoError(t, err)

			mpub, err := mlPub.OutPublic.Contents()
			require.NoError(t, err)

			// kemDetail, err := mpub.Parameters.MLKEMDetail()
			// require.NoError(t, err)

			//t.Logf("KEM MLKEMDetail.ParameterSet: %v\n", kemDetail.ParameterSet)

			kemu, err := mpub.Unique.KEM()
			require.NoError(t, err)

			// encode as pem
			// pux := &SubjectPublicKeyInfo{
			// 	Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
			// 	PublicKey: asn1.BitString{
			// 		Bytes:     kemu.Buffer,
			// 		BitLength: len(kemu.Buffer) * 8,
			// 	},
			// }
			// mlpubPEMBytes, err := asn1.Marshal(*pux)
			// require.NoError(t, err)

			// mlPubPEM := pem.EncodeToMemory(
			// 	&pem.Block{
			// 		Type:  "PUBLIC KEY",
			// 		Bytes: mlpubPEMBytes,
			// 	},
			// )

			//t.Logf("MLKEM PublicKey \n%s\n", mlPubPEM)

			mlkf := keyfile.NewTPMKey(
				keyfile.OIDLoadableKey,
				mlkemResponse.OutPublic,
				mlkemResponse.OutPrivate,
				keyfile.WithParent(tpm2.TPMHandle(uint(tpm2.TPMRHOwner.HandleValue()))))

			var mlprivateBuf bytes.Buffer
			err = keyfile.Encode(&mlprivateBuf, mlkf)
			require.NoError(t, err)

			//t.Logf("MLKEM PrivateKey \n%s\n", mlprivateBuf.Bytes())

			mlflushContextCmd := tpm2.FlushContext{
				FlushHandle: mlKey.ObjectHandle,
			}
			_, err = mlflushContextCmd.Execute(rwr)

			// now write the hpke public key

			var keybt []byte

			ek, err := mlkem.NewEncapsulationKey768(kemu.Buffer)
			require.NoError(t, err)

			hybridPub, err := hpke.NewHybridPublicKey(ek, ecdhPubKey)
			require.NoError(t, err)
			keybt = hybridPub.Bytes()

			hpkesub := &SubjectPublicKeyInfo{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768ECDHP256_OID},
				PublicKey: asn1.BitString{
					Bytes:     keybt,
					BitLength: len(keybt) * 8,
				},
			}
			hpkePEMBytes, err := asn1.Marshal(*hpkesub)
			require.NoError(t, err)

			hpkePubPEM := pem.EncodeToMemory(
				&pem.Block{
					Type:  "PUBLIC KEY",
					Bytes: hpkePEMBytes,
				},
			)
			//t.Logf("Hybrid PublicKey \n%s\n", hpkePubPEM)

			///  DECRYPT
			puBlock, _ := pem.Decode(hpkePubPEM)

			var pui SubjectPublicKeyInfo
			_, err = asn1.Unmarshal(puBlock.Bytes, &pui)
			require.NoError(t, err)

			kem := hpke.MLKEM768P256()
			hpkePubKey, err := kem.NewPublicKey(pui.PublicKey.Bytes)
			require.NoError(t, err)

			kdf, aead := hpke.HKDFSHA256(), hpke.AES256GCM()

			info := []byte("app-context")
			msg := []byte("secret payload")

			ciphertext, err := hpke.Seal(hpkePubKey, kdf, aead, info, msg)
			require.NoError(t, err)

			//t.Logf("ciphertext: %s\n", hex.EncodeToString(ciphertext))

			// ***************************************************

			mlkfd, err := keyfile.Decode(mlprivateBuf.Bytes())
			require.NoError(t, err)

			dkf, err := keyfile.Decode(dkprivateBuf.Bytes())
			require.NoError(t, err)

			plaintext, err := OpenHybrid(rwr, mlkfd, dkf, kem, kdf, aead, info, ciphertext)
			require.NoError(t, err)

			require.True(t, bytes.Equal(plaintext, msg))

			// // Test with sender, recipient and AAD

			aad := []byte("myaad")

			enc, sender, err := hpke.NewSender(hpkePubKey, kdf, aead, info)
			require.NoError(t, err)

			sciphertext, err := sender.Seal(aad, msg)
			require.NoError(t, err)

			rdec, err := NewRecipientHybrid(rwr, mlkfd, dkf, kem, kdf, aead, info, enc)
			require.NoError(t, err)

			dec, err := rdec.Open(aad, sciphertext)
			require.NoError(t, err)

			require.True(t, bytes.Equal(dec, msg))

		})
	}
}

func TestKEM(t *testing.T) {

	tests := []struct {
		name    string
		keytype string
	}{
		{"test_dh_p256", "p256"},
		// {"test_dh_p384", "p384"},
		{"test_dh_p521", "p521"},
		{"test_ml_768", "ml768"},
		{"test_ml_1024", "ml1024"},
	}

	rwc, err := openTPM(swTPMPath)
	require.NoError(t, err)
	defer rwc.Close()
	rwr := transport.FromReadWriter(rwc)

	cmdPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(keyfile.ECCSRK_H2_Template),
	}
	primaryKey, err := cmdPrimary.Execute(rwr)
	require.NoError(t, err)

	defer func() {
		flushContextCmd := tpm2.FlushContext{
			FlushHandle: primaryKey.ObjectHandle,
		}
		_, _ = flushContextCmd.Execute(rwr)
	}()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			//t.Logf("generating key for %s\n", tc.keytype)

			var keyTemplate tpm2.TPMTPublic
			var hashAlg tpm2.TPMIAlgHash

			if tc.keytype == "p256" || tc.keytype == "p358" || tc.keytype == "p521" {
				var curveID tpm2.TPMIECCCurve
				switch tc.keytype {
				case "p256":
					curveID = tpm2.TPMECCNistP256
					hashAlg = tpm2.TPMAlgSHA256
				case "p384":
					curveID = tpm2.TPMECCNistP384
					hashAlg = tpm2.TPMAlgSHA384
				case "p521":
					curveID = tpm2.TPMECCNistP521
					hashAlg = tpm2.TPMAlgSHA512
				default:
					t.Errorf("unsupported keytype %s", tc.keytype)
				}
				keyTemplate = tpm2.TPMTPublic{
					Type:    tpm2.TPMAlgECC,
					NameAlg: tpm2.TPMAlgSHA256,
					ObjectAttributes: tpm2.TPMAObject{
						FixedTPM:            true,
						FixedParent:         true,
						SensitiveDataOrigin: true,
						UserWithAuth:        true,
						Decrypt:             true,
					},
					Parameters: tpm2.NewTPMUPublicParms(
						tpm2.TPMAlgECC,
						&tpm2.TPMSECCParms{
							CurveID: curveID,
							Symmetric: tpm2.TPMTSymDefObject{
								Algorithm: tpm2.TPMAlgNull,
							},
							Scheme: tpm2.TPMTECCScheme{
								Scheme: tpm2.TPMAlgECDH,
								Details: tpm2.NewTPMUAsymScheme(
									tpm2.TPMAlgECDH,
									&tpm2.TPMSKeySchemeECDH{
										HashAlg: tpm2.TPMAlgSHA256,
									},
								),
							},
							KDF: tpm2.TPMTKDFScheme{
								Scheme:  tpm2.TPMAlgHKDF,
								Details: tpm2.NewTPMUKDFScheme(tpm2.TPMAlgHKDF, &tpm2.TPMSKDFSchemeHKDF{HashAlg: hashAlg}),
							},
						},
					),
				}
			} else if tc.keytype == "ml768" || tc.keytype == "ml1024" {
				var mlsize tpm2.TPMMLKEMParameter
				switch tc.keytype {
				case "ml768":
					mlsize = tpm2.TPMMLKEM768
				case "ml1024":
					mlsize = tpm2.TPMMLKEM1024
				default:
					t.Errorf("unsupported kem size %s", tc.keytype)
				}

				keyTemplate = tpm2.TPMTPublic{
					Type:    tpm2.TPMAlgMLKEM,
					NameAlg: tpm2.TPMAlgSHA256,
					ObjectAttributes: tpm2.TPMAObject{
						FixedTPM:            true,
						FixedParent:         true,
						SensitiveDataOrigin: true,
						UserWithAuth:        true,
						Decrypt:             true,
					},
					AuthPolicy: tpm2.TPM2BDigest{},
					Parameters: tpm2.NewTPMUPublicParms(
						tpm2.TPMAlgMLKEM,
						&tpm2.TPMSMLKEMParms{
							ParameterSet: tpm2.TPMIMLKEMParam(mlsize),
						},
					),
				}
			} else {
				t.Errorf("unsupported key %s", tc.keytype)
			}

			kemResponse, err := tpm2.Create{
				ParentHandle: tpm2.AuthHandle{
					Handle: primaryKey.ObjectHandle,
					Name:   primaryKey.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				InPublic: tpm2.New2B(keyTemplate),
			}.Execute(rwr)
			require.NoError(t, err)

			cKey, err := tpm2.Load{
				ParentHandle: tpm2.NamedHandle{
					Handle: primaryKey.ObjectHandle,
					Name:   primaryKey.Name,
				},
				InPrivate: kemResponse.OutPrivate,
				InPublic:  kemResponse.OutPublic,
			}.Execute(rwr)
			require.NoError(t, err)

			defer func() {
				flushContextCmd := tpm2.FlushContext{
					FlushHandle: cKey.ObjectHandle,
				}
				_, err = flushContextCmd.Execute(rwr)
			}()

			// ******************************************
			rp, err := tpm2.ReadPublic{
				ObjectHandle: cKey.ObjectHandle,
			}.Execute(rwr)
			require.NoError(t, err)

			tpmPub, err := rp.OutPublic.Contents()
			require.NoError(t, err)

			var pubPEMBytes []byte
			if tc.keytype == "p256" || tc.keytype == "p358" || tc.keytype == "p521" {
				ecDetail, err := tpmPub.Parameters.ECCDetail()
				require.NoError(t, err)

				eccUnique, err := tpmPub.Unique.ECC()
				require.NoError(t, err)

				ecdhPubKey, err := tpm2.ECDHPub(ecDetail, eccUnique)
				require.NoError(t, err)

				pubPEMBytes, err = x509.MarshalPKIXPublicKey(ecdhPubKey)
				require.NoError(t, err)
			} else if tc.keytype == "ml768" || tc.keytype == "ml1024" {
				pub, err := kemResponse.OutPublic.Contents()
				require.NoError(t, err)
				// kemDetail, err := pub.Parameters.MLKEMDetail()
				// require.NoError(t, err)
				//t.Logf("KEM Type: %v\n", kemDetail.ParameterSet)

				kemu, err := pub.Unique.KEM()
				require.NoError(t, err)

				var kemoid asn1.ObjectIdentifier
				if tc.keytype == "ml768" {
					kemoid = MLKEM768_OID
				} else if tc.keytype == "ml1024" {
					kemoid = MLKEM1024_OID
				}
				// encode as pem
				pux := &SubjectPublicKeyInfo{
					Algorithm: pkix.AlgorithmIdentifier{Algorithm: kemoid},
					PublicKey: asn1.BitString{
						Bytes:     kemu.Buffer,
						BitLength: len(kemu.Buffer) * 8,
					},
				}
				pubPEMBytes, err = asn1.Marshal(*pux)
				require.NoError(t, err)

			} else {
				t.Errorf("unsupported key %s", tc.keytype)
			}

			akPubPEM := pem.EncodeToMemory(
				&pem.Block{
					Type:  "PUBLIC KEY",
					Bytes: pubPEMBytes,
				},
			)

			// ***************************************************

			kf := keyfile.NewTPMKey(
				keyfile.OIDLoadableKey,
				kemResponse.OutPublic,
				kemResponse.OutPrivate,
				keyfile.WithParent(tpm2.TPMHandle(uint(tpm2.TPMRHOwner.HandleValue()))))

			var kfbuf bytes.Buffer

			err = keyfile.Encode(&kfbuf, kf)
			require.NoError(t, err)

			flushContextCmd := tpm2.FlushContext{
				FlushHandle: cKey.ObjectHandle,
			}
			_, err = flushContextCmd.Execute(rwr)

			// t.Logf("Public Key: \n%s\n", akPubPEM)
			// t.Logf("Private Key: \n%s\n", buf.Bytes())

			//t.Log("Decrypting")

			// or get it from the PEM
			puBlock, _ := pem.Decode(akPubPEM)

			pubAny, err := x509.ParsePKIXPublicKey(puBlock.Bytes)
			require.NoError(t, err)

			var kem hpke.KEM
			var hpkePubKey hpke.PublicKey
			switch tc.keytype {
			case "ml768":
				kem = hpke.MLKEM768()
				encapKey, ok := pubAny.(crypto.Encapsulator)
				require.True(t, ok)

				hpkePubKey, err = hpke.NewMLKEMPublicKey(encapKey)
				require.NoError(t, err)
			case "ml1024":
				kem = hpke.MLKEM1024()
				encapKey, ok := pubAny.(crypto.Encapsulator)
				require.True(t, ok)
				hpkePubKey, err = hpke.NewMLKEMPublicKey(encapKey)
				require.NoError(t, err)

			case "p256":
				kem = hpke.DHKEM(ecdh.P256())
				ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
				require.True(t, ok)

				ecdhPub, err := ecdsaPub.ECDH()
				require.NoError(t, err)

				hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
				require.NoError(t, err)
			case "p348":
				kem = hpke.DHKEM(ecdh.P384())

				ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
				require.True(t, ok)

				ecdhPub, err := ecdsaPub.ECDH()
				require.NoError(t, err)

				hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
				require.NoError(t, err)
			case "p521":
				kem = hpke.DHKEM(ecdh.P521())
				ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
				require.True(t, ok)

				ecdhPub, err := ecdsaPub.ECDH()
				require.NoError(t, err)

				hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
				require.NoError(t, err)
			default:
				t.Errorf("unsupported kem size %s", tc.keytype)
			}

			kdf, aead := hpke.HKDFSHA256(), hpke.AES256GCM()

			info := []byte("app-context")
			msg := []byte("secret payload")

			ciphertext, err := hpke.Seal(hpkePubKey, kdf, aead, info, msg)
			require.NoError(t, err)

			// ***************************************************

			dkf, err := keyfile.Decode(kf.Bytes())
			require.NoError(t, err)

			plaintext, err := Open(rwr, dkf, kem, kdf, aead, info, ciphertext)
			require.NoError(t, err)

			require.True(t, bytes.Equal(plaintext, msg))

			// Test with sender, recipient and AAD

			aad := []byte("myaad")

			enc, sender, err := hpke.NewSender(hpkePubKey, kdf, aead, info)
			require.NoError(t, err)
			sciphertext, err := sender.Seal(aad, msg)
			require.NoError(t, err)

			rdec, err := NewRecipient(rwr, kf, kem, kdf, aead, info, enc)
			require.NoError(t, err)

			dec, err := rdec.Open(aad, sciphertext)
			require.NoError(t, err)

			require.True(t, bytes.Equal(msg, dec))

		})
	}
}
