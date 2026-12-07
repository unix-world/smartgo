
package pkie

// r.20260922
// insipred from: github.com/youmark/pkcs8 # License: MIT
// (c) 2026-present unix-world.org
// License: BSD

import (
	"log"
	"errors"

	"encoding/asn1"

	"hash"
	"crypto"
	"crypto/sha512"

	"github.com/unix-world/smartgo/crypto/sha3"
	"github.com/unix-world/smartgo/crypto/pbkdf2"

	"github.com/unix-world/smartgo/crypto/pki"
)


var (
	oidPKCS5PBKDF2        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	oidHMACWithSHA512     = asn1.ObjectIdentifier{1,  2, 840, 113549, 2, 11}
	oidHMACWithSH3A512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 16} // default
)


func init() {
	//--
	registerKDF(oidPKCS5PBKDF2, func() kDFParameters {
		return new(pbkdf2Params)
	})
	//--
} //END FUNCTION


func newHashFromPRF(ai pki.AlgorithmIdentifier) (func() hash.Hash, error) {
	//--
	switch {
		case len(ai.Algorithm) == 0 || ai.Algorithm.Equal(oidHMACWithSH3A512):
			if(dEBUG) {
				log.Println("[DEBUG]", "pkie [newHashFromPRF]: Debug: using SHA3-512")
			} //end if
			return sha3.New512, nil
		case ai.Algorithm.Equal(oidHMACWithSH3A512):
			if(dEBUG) {
				log.Println("[DEBUG]", "pkie [newHashFromPRF]: Debug: using SHA-512")
			} //end if
			return sha512.New, nil
		default:
			// N/A
	} //end switch
	//--
	return nil, errors.New("pkcs8: unsupported hash function")
	//--
} //END FUNCTION


func newPRFParamFromHash(h crypto.Hash) (pki.AlgorithmIdentifier, error) {
	//--
	switch h {
		case crypto.SHA3_512:
			if(dEBUG) {
				log.Println("[DEBUG]", "pkie [newPRFParamFromHash]: Debug: using SHA3-512")
			}
			return pki.AlgorithmIdentifier{
				Algorithm:  oidHMACWithSH3A512,
				Parameters: asn1.RawValue{Tag: asn1.TagNull},
			}, nil
		case crypto.SHA512:
			if(dEBUG) {
				log.Println("[DEBUG]", "pkie [newPRFParamFromHash]: Debug: using SHA-512")
			}
			return pki.AlgorithmIdentifier{
				Algorithm:  oidHMACWithSH3A512,
				Parameters: asn1.RawValue{Tag: asn1.TagNull},
			}, nil
	} //end switch
	//--
	return pki.AlgorithmIdentifier{}, errors.New("pkcs8: unsupported hash function")
	//--
} //END FUNCTION


type pbkdf2Params struct {
	Salt           []byte
	IterationCount int
	PRF            pki.AlgorithmIdentifier `asn1:"optional"`
}


func (p pbkdf2Params) DeriveKey(password []byte, size int) (key []byte, err error) {
	//--
	h, err := newHashFromPRF(p.PRF)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	return pbkdf2.Key(password, p.Salt, p.IterationCount, size, h), nil
	//--
} //END FUNCTION


// PBKDF2Opts contains options for the PBKDF2 key derivation function.
type PBKDF2Opts struct {
	SaltSize       int
	IterationCount int
	HMACHash       crypto.Hash
}


func (p PBKDF2Opts) DeriveKey(password, salt []byte, size int) (key []byte, params kDFParameters, err error) {
	//--
	key = pbkdf2.Key(password, salt, p.IterationCount, size, p.HMACHash.New)
	prfParam, err := newPRFParamFromHash(p.HMACHash)
	if(err != nil) {
		return nil, nil, err
	} //end if
	params = pbkdf2Params{salt, p.IterationCount, prfParam}
	//--
	return key, params, nil
	//--
} //END FUNCTION


func (p PBKDF2Opts) GetSaltSize() int {
	//--
	return p.SaltSize
	//--
} //END FUNCTION


func (p PBKDF2Opts) OID() asn1.ObjectIdentifier {
	//--
	return oidPKCS5PBKDF2
	//--
} //END FUNCTION


// #end
