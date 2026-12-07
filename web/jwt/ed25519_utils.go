
package jwt

// modified by unixman r.20260922

import (
	"errors"

	crand "crypto/rand"

	ed25519 "github.com/unix-world/smartgo/crypto/eddsa/ed25519"

	"crypto/x509"
	"encoding/pem"
)

var (
	ErrNotEdPrivateKey error = errors.New("key is not a valid Ed25519 private key")
	ErrNotEdPublicKey  error = errors.New("key is not a valid Ed25519 public key")

	ErrKeyMustBePEMEncoded error = errors.New("invalid key: Key must be a PEM encoded PKCS1 or PKCS8 key")
)


//-- unixman

func GenerateEdPrivateAndPublicKeys(secret []byte) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	defer panicHandler() // by unixman
	var privKey ed25519.PrivateKey
	if(len(secret) > 0) {
		if(len(secret) != ed25519.SeedSize) {
			return nil, nil, errors.New("Secret Key Size must be 32 bytes")
		}
		privKey = ed25519.NewKeyFromSeed([]byte(secret))
	} else {
		var errKey error = nil
		_, privKey, errKey = ed25519.GenerateKey(crand.Reader)
		if(errKey != nil) {
			return nil, nil, errKey
		}
	}
	if(len(privKey) <= 0) {
		return nil, nil, errors.New("Private Key is Null")
	}
	pubKey := GetEdPublicKeyFromPrivateKey(privKey)
	if(len(pubKey) <= 0) {
		return nil, nil, errors.New("Public Key is Null")
	}
	return privKey, pubKey, nil
}

func GetEdPublicKeyFromPrivateKey(privateKey ed25519.PrivateKey) ed25519.PublicKey {
	defer panicHandler() // by unixman
	return ed25519.GetPublicKeyFromPrivateKey(privateKey)
}

func GetEdPrivateKeyToBytes(privateKey ed25519.PrivateKey) []byte {
	return ed25519.GetPrivateKeyToBytes(privateKey)
}

func GetEdPublicKeyToBytes(publicKey ed25519.PublicKey) []byte {
	return ed25519.GetPublicKeyToBytes(publicKey)
}

func GetEdPrivateKeyFromBytes(pKey []byte) ed25519.PrivateKey {
	return ed25519.GetPrivateKeyFromBytes(pKey)
}

func GetEdPublicKeyFromBytes(pKey []byte) ed25519.PublicKey {
	return ed25519.GetPublicKeyFromBytes(pKey)
}

//-- originals, modified: added panic handler, fix for null key detection

// ParseEdPrivateKeyFromPEM parses a PEM-encoded Edwards curve private key
func ParseEdPrivateKeyFromPEM(key []byte) (ed25519.PrivateKey, error) {
	defer panicHandler() // by unixman

	var err error

	// Parse PEM block
	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	// Parse the key
	var parsedKey interface{}
	if parsedKey, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		return nil, err
	}

	var pkey ed25519.PrivateKey
	var ok bool
	if pkey, ok = parsedKey.(ed25519.PrivateKey); !ok {
		return nil, ErrNotEdPrivateKey
	}

	//-- unixman
	if(pkey == nil) {
		return nil, errors.New("EdDSA PEM Parse, Private Key is Null")
	}
	//-- #

	return pkey, nil
}

// ParseEdPublicKeyFromPEM parses a PEM-encoded Edwards curve public key
func ParseEdPublicKeyFromPEM(key []byte) (ed25519.PublicKey, error) {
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
		return nil, err
	}

	var pkey ed25519.PublicKey
	var ok bool
	if pkey, ok = parsedKey.(ed25519.PublicKey); !ok {
		return nil, ErrNotEdPublicKey
	}

	//-- unixman
	if(pkey == nil) {
		return nil, errors.New("EdDSA PEM Parse, Public Key is Null")
	}
	//-- #

	return pkey, nil
}

//-- #

// #end
