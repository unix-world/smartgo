
package jwt

// added by unixman r.20250107 # modified r.20260922

import (
	"errors"

	crand "crypto/rand"

	edx25519 "github.com/unix-world/smartgo/crypto/eddsa/edx25519"
)

var (
	ErrNotEdxPrivateKey error = errors.New("key is not a valid Edx25519 private key")
	ErrNotEdxPublicKey  error = errors.New("key is not a valid Edx25519 public key")
)


//-- unixman

func GenerateEdxPrivateAndPublicKeys(secret []byte) (edx25519.PrivateKey, edx25519.PublicKey, error) {
	defer panicHandler() // by unixman
	var privKey edx25519.PrivateKey
	if(len(secret) > 0) {
		if(len(secret) != edx25519.SeedSize) {
			return nil, nil, errors.New("Secret Key Size must be 32 bytes")
		}
		privKey = edx25519.NewKeyFromSeed([]byte(secret))
	} else {
		var errKey error = nil
		_, privKey, errKey = edx25519.GenerateKey(crand.Reader)
		if(errKey != nil) {
			return nil, nil, errKey
		}
	}
	if(len(privKey) <= 0) {
		return nil, nil, errors.New("Private Key is Null")
	}
	pubKey := GetEdxPublicKeyFromPrivateKey(privKey)
	if(len(pubKey) <= 0) {
		return nil, nil, errors.New("Public Key is Null")
	}
	return privKey, pubKey, nil
}

func GetEdxPublicKeyFromPrivateKey(privateKey edx25519.PrivateKey) edx25519.PublicKey {
	defer panicHandler() // by unixman
	return edx25519.GetPublicKeyFromPrivateKey(privateKey)
}

func GetEdxPrivateKeyToBytes(privateKey edx25519.PrivateKey) []byte {
	return edx25519.GetPrivateKeyToBytes(privateKey)
}

func GetEdxPublicKeyToBytes(publicKey edx25519.PublicKey) []byte {
	return edx25519.GetPublicKeyToBytes(publicKey)
}

func GetEdxPrivateKeyFromBytes(pKey []byte) edx25519.PrivateKey {
	return edx25519.GetPrivateKeyFromBytes(pKey)
}

func GetEdxPublicKeyFromBytes(pKey []byte) edx25519.PublicKey {
	return edx25519.GetPublicKeyFromBytes(pKey)
}

//-- #

// Edx25519 is not official algo, is a modified algo from Ed25519 thus not have PEM support, can be only used with JWT in EdDSA form

//--

// #end
