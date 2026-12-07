
package jwt

// added by unixman r.20250107 # modified r.20260922

import (
	"errors"

	crand "crypto/rand"

	ed448 "github.com/unix-world/smartgo/crypto/eddsa/ed448"
)

var (
	ErrNotEdzPrivateKey error = errors.New("key is not a valid Ed448 private key")
	ErrNotEdzPublicKey  error = errors.New("key is not a valid Ed448 public key")
)


//-- unixman

func GenerateEdzPrivateAndPublicKeys(secret []byte) (ed448.PrivateKey, ed448.PublicKey, error) {
	defer panicHandler() // by unixman
	var privKey ed448.PrivateKey
	if(len(secret) > 0) {
		if(len(secret) != ed448.SeedSize) {
			return nil, nil, errors.New("Secret Key Size must be 57 bytes")
		}
		privKey = ed448.NewKeyFromSeed([]byte(secret))
	} else {
		var errKey error = nil
		_, privKey, errKey = ed448.GenerateKey(crand.Reader)
		if(errKey != nil) {
			return nil, nil, errKey
		}
	}
	if(len(privKey) <= 0) {
		return nil, nil, errors.New("Private Key is Null")
	}
	pubKey := GetEdzPublicKeyFromPrivateKey(privKey)
	if(len(pubKey) <= 0) {
		return nil, nil, errors.New("Public Key is Null")
	}
	return privKey, pubKey, nil
}

func GetEdzPublicKeyFromPrivateKey(privateKey ed448.PrivateKey) ed448.PublicKey {
	defer panicHandler() // by unixman
	return ed448.GetPublicKeyFromPrivateKey(privateKey)
}

func GetEdzPrivateKeyToBytes(privateKey ed448.PrivateKey) []byte {
	return ed448.GetPrivateKeyToBytes(privateKey)
}

func GetEdzPublicKeyToBytes(publicKey ed448.PublicKey) []byte {
	return ed448.GetPublicKeyToBytes(publicKey)
}

func GetEdzPrivateKeyFromBytes(pKey []byte) ed448.PrivateKey {
	return ed448.GetPrivateKeyFromBytes(pKey)
}

func GetEdzPublicKeyFromBytes(pKey []byte) ed448.PublicKey {
	return ed448.GetPublicKeyFromBytes(pKey)
}

//-- #

// Edx448 does not yet have have PEM support from X509, can be only used with JWT in EdDSA form

//--

// #end
