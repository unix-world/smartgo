
package jwt

// added by unixman r.20250107 # modified r.20260922

import (
	"errors"

	crand "crypto/rand"

	edx448 "github.com/unix-world/smartgo/crypto/eddsa/edx448"
)

var (
	ErrNotEdzxPrivateKey error = errors.New("key is not a valid Edx448 private key")
	ErrNotEdzxPublicKey  error = errors.New("key is not a valid Edx448 public key")
)


//-- unixman

func GenerateEdzxPrivateAndPublicKeys(secret []byte) (edx448.PrivateKey, edx448.PublicKey, error) {
	defer panicHandler() // by unixman
	var privKey edx448.PrivateKey
	if(len(secret) > 0) {
		if(len(secret) != edx448.SeedSize) {
			return nil, nil, errors.New("Secret Key Size must be 57 bytes")
		}
		privKey = edx448.NewKeyFromSeed([]byte(secret))
	} else {
		var errKey error = nil
		_, privKey, errKey = edx448.GenerateKey(crand.Reader)
		if(errKey != nil) {
			return nil, nil, errKey
		}
	}
	if(len(privKey) <= 0) {
		return nil, nil, errors.New("Private Key is Null")
	}
	pubKey := GetEdzxPublicKeyFromPrivateKey(privKey)
	if(len(pubKey) <= 0) {
		return nil, nil, errors.New("Public Key is Null")
	}
	return privKey, pubKey, nil
}

func GetEdzxPublicKeyFromPrivateKey(privateKey edx448.PrivateKey) edx448.PublicKey {
	defer panicHandler() // by unixman
	return edx448.GetPublicKeyFromPrivateKey(privateKey)
}

func GetEdzxPrivateKeyToBytes(privateKey edx448.PrivateKey) []byte {
	return edx448.GetPrivateKeyToBytes(privateKey)
}

func GetEdzxPublicKeyToBytes(publicKey edx448.PublicKey) []byte {
	return edx448.GetPublicKeyToBytes(publicKey)
}

func GetEdzxPrivateKeyFromBytes(pKey []byte) edx448.PrivateKey {
	return edx448.GetPrivateKeyFromBytes(pKey)
}

func GetEdzxPublicKeyFromBytes(pKey []byte) edx448.PublicKey {
	return edx448.GetPublicKeyFromBytes(pKey)
}

//-- #

// Edx448 is not official algo, is a modified algo from Ed448 thus not have PEM support, can be only used with JWT in EdDSA form

//--

// #end
