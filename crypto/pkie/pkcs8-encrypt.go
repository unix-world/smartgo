
package pkie

// r.20260922
// insipred from: github.com/youmark/pkcs8 # License: MIT
// (c) 2026-present unix-world.org
// License: BSD

import (
	"fmt"
	"log"
	"errors"

	"encoding/asn1"

	"crypto"
	crand "crypto/rand"

	"github.com/unix-world/smartgo/crypto/pki"

//	"github.com/unix-world/smartgo/crypto/sha3"
)

const (
	issuerName string = "SmartGo.PKIE"

	CipherParamsDef string = "(PBKDF2/S=64;I=250c)"
	CipherParamsAlt string = "(SCRYPT/S=64;I=250c)"

	CipherDef  string = issuerName + "/AES-256-GCM.SHA3-512"
	CipherAlt1 string = issuerName + "/AES-256-GCM.SHA-512"

	CipherAlt2 string = issuerName + "/AES-256-CBC.SHA3-512"
	CipherAlt3 string = issuerName + "/AES-256-CBC.SHA-512"

	dEBUG bool = false
)


var oidPBES2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}

// DefaultOpts are the default options for encrypting a key if none are given.
// The defaults can be changed by the library user.
var DefaultOpts = &Opts{
//	Cipher: AES256CBC,
	Cipher: AES256GCM, // unixman

	kDFOpts: PBKDF2Opts{
	//	SaltSize:           8,
		SaltSize:          64, // unixman ; 512 bit

	//	IterationCount: 10000,
		IterationCount:  2500, // unixman

	//	HMACHash:       crypto.SHA256,
		HMACHash:       crypto.SHA3_512,
	},
}

// kDFOpts contains options for a key derivation function.
// An implementation of this interface must be specified when encrypting a PKCS#8 key.
type kDFOpts interface {
	// DeriveKey derives a key of size bytes from the given password and salt.
	// It returns the key and the ASN.1-encodable parameters used.
	DeriveKey(password, salt []byte, size int) (key []byte, params kDFParameters, err error)
	// GetSaltSize returns the salt size specified.
	GetSaltSize() int
	// OID returns the OID of the KDF specified.
	OID() asn1.ObjectIdentifier
}

// kDFParameters contains parameters (salt, etc.) for a key deriviation function.
// It must be a ASN.1-decodable structure.
// An implementation of this interface is created when decoding an encrypted PKCS#8 key.
type kDFParameters interface {
	// DeriveKey derives a key of size bytes from the given password.
	// It uses the salt from the decoded parameters.
	DeriveKey(password []byte, size int) (key []byte, err error)
}

type encryptedPrivateKeyInfo struct {
	EncryptionAlgorithm pki.AlgorithmIdentifier
	EncryptedData       []byte
}

type pbes2Params struct {
	KeyDerivationFunc pki.AlgorithmIdentifier
	EncryptionScheme  pki.AlgorithmIdentifier
}

// Opts contains options for encrypting a PKCS#8 key.
type Opts struct {
	Cipher  Cipher
	kDFOpts kDFOpts
}

// Cipher represents a cipher for encrypting the key material.
type Cipher interface {
	// IVSize returns the IV size of the cipher, in bytes.
	IVSize() int

	// KeySize returns the key size of the cipher, in bytes.
	KeySize() int

	// Encrypt encrypts the key material.
	Encrypt(key, iv, plaintext []byte) ([]byte, error)

	// Decrypt decrypts the key material.
	Decrypt(key, iv, ciphertext []byte) ([]byte, error)

	// OID returns the OID of the cipher specified.
	OID() asn1.ObjectIdentifier
}


var ciphers = make(map[string]func() Cipher)

// RegisterCipher registers a function that returns a new instance of the given
// cipher. This allows the library to support client-provided ciphers.
func registerCipher(oid asn1.ObjectIdentifier, cipher func() Cipher) {
	//--
	ciphers[oid.String()] = cipher
	//--
} //END FUNCTION


var kdfs = make(map[string]func() kDFParameters)

// RegisterKDF registers a function that returns a new instance of the given KDF
// parameters. This allows the library to support client-provided KDFs.
func registerKDF(oid asn1.ObjectIdentifier, params func() kDFParameters) {
	//--
	kdfs[oid.String()] = params
	//--
} //END FUNCTION


// Encrypts an already Marshaled PKCS8 private key into DER-encrypted PKCS#8 with the given options.
func EncryptPKCS8PrivateKey(pkey []byte, password []byte, opts *Opts) ([]byte, error) {
	//--
	// expects priv being already marshaled with MarshalPKCS8PrivateKey()
	//--
	if(len(password) <= 0) {
		return nil, errors.New("pki encrypt pkcs8: password is empty")
	} //end if
	//--
	if(opts == nil) {
		opts = DefaultOpts
	} //end if
	if(dEBUG) {
		log.Println("[DEBUG]", "pkie [EncryptPKCS8PrivateKey] Options:", fmt.Sprintf("%#v", opts))
	} //end if
	//--
	var err error
	//--
	encAlg := opts.Cipher
	//--
	salt := make([]byte, opts.kDFOpts.GetSaltSize())
	_, err = crand.Read(salt)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	iv := make([]byte, encAlg.IVSize())
	_, err = crand.Read(iv)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	key, kdfParams, err := opts.kDFOpts.DeriveKey(password, salt, encAlg.KeySize())
	if(err != nil) {
		return nil, err
	} //end if
	encryptedKey, err := encAlg.Encrypt(key, iv, pkey)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	marshalledParams, err := asn1.Marshal(kdfParams)
	if(err != nil) {
		return nil, err
	} //end if
	keyDerivationFunc := pki.AlgorithmIdentifier{
		Algorithm:  opts.kDFOpts.OID(),
		Parameters: asn1.RawValue{FullBytes: marshalledParams},
	}
	marshalledIV, err := asn1.Marshal(iv)
	if(err != nil) {
		return nil, err
	} //end if
	encryptionScheme := pki.AlgorithmIdentifier{
		Algorithm:  encAlg.OID(),
		Parameters: asn1.RawValue{FullBytes: marshalledIV},
	}
	encryptionAlgorithmParams := pbes2Params{
		EncryptionScheme:  encryptionScheme,
		KeyDerivationFunc: keyDerivationFunc,
	}
	//--
	marshalledEncryptionAlgorithmParams, err := asn1.Marshal(encryptionAlgorithmParams)
	if(err != nil) {
		return nil, err
	} //end if
	encryptionAlgorithm := pki.AlgorithmIdentifier{
		Algorithm:  oidPBES2,
		Parameters: asn1.RawValue{FullBytes: marshalledEncryptionAlgorithmParams},
	}
	encryptedPkey := encryptedPrivateKeyInfo{
		EncryptionAlgorithm: encryptionAlgorithm,
		EncryptedData:       encryptedKey,
	}
	//--
	asnBytes, errAsn := asn1.Marshal(encryptedPkey)
	if(errAsn != nil) {
		return nil, errors.New("pki encrypt pkcs8: ASN.1 marshal failed: " + errAsn.Error())
	} //end if
	if(len(asnBytes) <= 0) {
		return nil, errors.New("pki encrypt pkcs8: ASN.1 marshal failed, null")
	} //end if
	//--
	return asnBytes, nil
	//--
} //END FUNCTION


// Decrypts DER-encrypted PKCS#8 private key.
func DecryptPKCS8PrivateKey(der []byte, password []byte) ([]byte, error) {
	//--
	// expects priv being already encrypted with EncryptPKCS8PrivateKey()
	//--
	if(len(password) <= 0) {
		return nil, errors.New("pkie.pkcs8: password is empty")
	} //end if
	//-- Use the password provided to decrypt the private key
	var privKey encryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(der, &privKey); err != nil {
		return nil, errors.New("pkie.pkcs8: only PKCS #5 v2.0 supported")
	} //end if
	if !privKey.EncryptionAlgorithm.Algorithm.Equal(oidPBES2) {
		return nil, errors.New("pkie.pkcs8: only PBES2 supported")
	} //end if
	//--
	var params pbes2Params
	if _, err := asn1.Unmarshal(privKey.EncryptionAlgorithm.Parameters.FullBytes, &params); err != nil {
		return nil, errors.New("pkie.pkcs8: invalid PBES2 parameters")
	} //end if
	//--
	cipher, iv, err := parseEncryptionScheme(params.EncryptionScheme)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	kdfParams, err := parseKeyDerivationFunc(params.KeyDerivationFunc)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	keySize := cipher.KeySize()
	symkey, err := kdfParams.DeriveKey(password, keySize)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	encryptedKey := privKey.EncryptedData
	decryptedKey, err := cipher.Decrypt(symkey, iv, encryptedKey)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	return decryptedKey, nil
	//--
} //END FUNCTION


func parseKeyDerivationFunc(keyDerivationFunc pki.AlgorithmIdentifier) (kDFParameters, error) {
	//--
	oid := keyDerivationFunc.Algorithm.String()
	newParams, ok := kdfs[oid]
	if(!ok) {
		return nil, fmt.Errorf("pkie.pkcs8: unsupported KDF (OID: %s)", oid)
	} //end if
	//--
	params := newParams()
	_, err := asn1.Unmarshal(keyDerivationFunc.Parameters.FullBytes, params)
	if(err != nil) {
		return nil, errors.New("pkie.pkcs8: invalid KDF parameters")
	} //end if
	//--
	return params, nil
	//--
} //END FUNCTION


func parseEncryptionScheme(encryptionScheme pki.AlgorithmIdentifier) (Cipher, []byte, error) {
	//--
	oid := encryptionScheme.Algorithm.String()
	newCipher, ok := ciphers[oid]
	if(!ok) {
		return nil, nil, fmt.Errorf("pkie.pkcs8: unsupported cipher (OID: %s)", oid)
	} //end if
	//--
	cipher := newCipher()
	var iv []byte
	if _, err := asn1.Unmarshal(encryptionScheme.Parameters.FullBytes, &iv); err != nil {
		return nil, nil, errors.New("pkie.pkcs8: invalid cipher parameters")
	} //end if
	//--
	return cipher, iv, nil
	//--
} //END FUNCTION


// #end
