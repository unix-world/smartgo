
package jwt

// modified by unixman r.20260922

import (
	"errors"

	"bytes"
	"strings"

	"io"
	crand "crypto/rand"

	"crypto/elliptic"
	"crypto/ecdsa"

	ecdsa_det "github.com/unix-world/smartgo/crypto/ecdsa-det"

	"crypto/x509"
	"encoding/pem"
)

var (
	ErrNotECPublicKey  = errors.New("key is not a valid ECDSA public key")
	ErrNotECPrivateKey = errors.New("key is not a valid ECDSA private key")
)

//-- unixman

// generates an ECDSA key deterministically from a random stream in a way compatible with Go 1.19's ecdsa.GenerateKey.
// this is required as a functionality to provide equivalent functionality such as EdDSA New Key from Seed
func GenerateEcPrivateAndPublicKeys(theMode string, secret []byte) ([]byte, []byte, error) {
	//--
	var curve elliptic.Curve
	//--
	theMode = strings.ToUpper(strings.TrimSpace(theMode))
	switch(theMode) {
		case "ECP224": 	fallthrough // ecdsa-p224
		case "ECXP224": 			// ecdsa-p224/sha3
			curve = elliptic.P224()
			break
		case "ECP256": 	fallthrough // ecdsa-p256
		case "ECXP256": 			// ecdsa-p256/sha3
			curve = elliptic.P256()
			break
		case "ECP384": 	fallthrough // ecdsa-p384
		case "ECXP384": 			// ecdsa-p384/sha3
			curve = elliptic.P384()
			break
		case "ECP521": 	fallthrough // ecdsa-p521
		case "ECXP521": 			// ecdsa-p521/sha3
			curve = elliptic.P521()
			break
		default:
			return nil, nil, errors.New("EcDSA KeyGen Failed, Unsupported Mode: `" + theMode + "`")
	} //end switch
	//--
	if(curve == nil) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Curve is Null")
	} //end if
	//--
	var privKey []byte
	var pubKey  []byte
	//--
	var sk *ecdsa.PrivateKey
	var errKg error
	if(len(secret) > 0) {
		if(len(secret) < curve.Params().BitSize/8 * 3/2) {
			return nil, nil, errors.New("Secret Key Size must be at least CurveSize * 3/2 (bytes)")
		} else if(len(secret) > curve.Params().BitSize/8 * 2) {
			return nil, nil, errors.New("Secret Key Size must be no more than CurveSize * 2 (bytes)")
		} //end if
		br := bytes.NewReader(secret)
		sk, errKg = ecdsa_det.GenerateLegacyKey(curve, io.Reader(br))
	} else {
		sk, errKg = ecdsa.GenerateKey(curve, crand.Reader)
	} //end if else
	if(errKg != nil) {
		return nil, nil, errors.New("EcDSA KeyGen Failed: " + errKg.Error())
	} //end if
	if(sk == nil) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Private Key is Null")
	} //end if
	var pk *ecdsa.PublicKey = &sk.PublicKey
	if(pk == nil) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Public Key is Null")
	} //end if
	//--
	var errSk error
	privKey, errSk = x509.MarshalPKCS8PrivateKey(sk)
	if(errSk != nil) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Private Key PKCS8 Error: " + errSk.Error())
	} //end if
	var errPk error
	pubKey, errPk = x509.MarshalPKIXPublicKey(pk)
	if(errPk != nil) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Public Key PKIX Error: " + errPk.Error())
	} //end if
	//--
	if(len(privKey) <= 0) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Private Key is Null")
	} //end if
	if(len(pubKey) <= 0) {
		return nil, nil, errors.New("EcDSA KeyGen Failed, Public Key is Null")
	} //end if
	//--
	return privKey, pubKey, nil
	//--
} //END FUNCTION

func GetEcPublicKeyFromPrivateKey(privateKey *ecdsa.PrivateKey) (*ecdsa.PublicKey, error) {
	defer panicHandler() // by unixman
	if(privateKey == nil) {
		return nil, errors.New("Private Key is Null (Input)")
	}
	var publicKey *ecdsa.PublicKey
	var okAssert bool = false
	publicKey, okAssert = privateKey.Public().(*ecdsa.PublicKey)
	if(!okAssert) {
		return nil, errors.New("Public Key is Null (Assert)")
	}
	if(publicKey == nil) {
		return nil, errors.New("Public Key is Null")
	}
	return publicKey, nil
}

func GetEcPrivateKeyFromBytes(privKey []byte) (*ecdsa.PrivateKey, error) {
	defer panicHandler() // by unixman
	if(privKey == nil) {
		return nil, errors.New("Private Key is Null (Input)")
	}
	prv, errParse := x509.ParsePKCS8PrivateKey(privKey) // modern
	if(errParse != nil) {
		return nil, errors.New("PKCS8: " + errParse.Error())
	}
	if(prv == nil) {
		return nil, errors.New("Private Key is Null (Parse)")
	}
	var privateKey *ecdsa.PrivateKey
	var okAssert bool
	privateKey, okAssert = prv.(*ecdsa.PrivateKey)
	if(!okAssert) {
		return nil, errors.New("Private Key is Null (Assert)")
	} //end if
	if(privateKey == nil) {
		return nil, errors.New("Private Key is Null")
	}
	return privateKey, nil
}


func GetEcPublicKeyFromBytes(pubKey []byte) (*ecdsa.PublicKey, error) {
	defer panicHandler() // by unixman
	if(pubKey == nil) {
		return nil, errors.New("Public Key is Null (Input)")
	}
	pub, errParse := x509.ParsePKIXPublicKey(pubKey) // modern
	if(errParse != nil) {
		return nil, errors.New("PKIX: " + errParse.Error())
	}
	if(pub == nil) {
		return nil, errors.New("Public Key is Null (Parse)")
	}
	var publicKey *ecdsa.PublicKey
	var okAssert bool
	publicKey, okAssert = pub.(*ecdsa.PublicKey)
	if(!okAssert) {
		return nil, errors.New("Public Key is Null (Assert)")
	} //end if
	if(publicKey == nil) {
		return nil, errors.New("Public Key is Null")
	}
	return publicKey, nil
}

//-- originals, modified: added panic handler, fix for null key detection

// ParseECPrivateKeyFromPEM parses a PEM encoded Elliptic Curve Private Key Structure
func ParseECPrivateKeyFromPEM(key []byte) (*ecdsa.PrivateKey, error) {
	defer panicHandler() // by unixman

	var err error

	// Parse PEM block
	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	// Parse the key
	var parsedKey interface{}
	if parsedKey, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
		if parsedKey, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			return nil, err
		}
	}

	var pkey *ecdsa.PrivateKey
	var ok bool
	if pkey, ok = parsedKey.(*ecdsa.PrivateKey); !ok {
		return nil, ErrNotECPrivateKey
	}

	//-- unixman
	if(pkey == nil) {
		return nil, errors.New("EcDSA PEM Parse, Private Key is Null")
	}
	//-- #

	return pkey, nil
}

// ParseECPublicKeyFromPEM parses a PEM encoded PKCS1 or PKCS8 public key
func ParseECPublicKeyFromPEM(key []byte) (*ecdsa.PublicKey, error) {
	defer panicHandler() // by unixman

	var err error

	// Parse PEM block
	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	// Parse the key
	var parsedKey interface{}
	if parsedKey, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			parsedKey = cert.PublicKey
		} else {
			return nil, err
		}
	}

	var pkey *ecdsa.PublicKey
	var ok bool
	if pkey, ok = parsedKey.(*ecdsa.PublicKey); !ok {
		return nil, ErrNotECPublicKey
	}

	//-- unixman
	if(pkey == nil) {
		return nil, errors.New("EcDSA PEM Parse, Public Key is Null")
	}
	//-- #

	return pkey, nil
}

//-- #

// #end
