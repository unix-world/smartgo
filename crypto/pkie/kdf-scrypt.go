
package pkie

// r.20260922
// insipred from: github.com/youmark/pkcs8 # License: MIT
// (c) 2026-present unix-world.org
// License: BSD

import (
	"encoding/asn1"

	"github.com/unix-world/smartgo/crypto/scrypt"
)


var (
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
)


func init() {
	registerKDF(oidScrypt, func() kDFParameters {
		return new(scryptParams)
	})
}


type scryptParams struct {
	Salt                     []byte
	CostParameter            int
	BlockSize                int
	ParallelizationParameter int
}


func (p scryptParams) DeriveKey(password []byte, size int) (key []byte, err error) {
	//--
	return scrypt.Key(password, p.Salt, p.CostParameter, p.BlockSize, p.ParallelizationParameter, size)
	//--
} //END FUNCTION


// ScryptOpts contains options for the scrypt key derivation function.
type scryptOpts struct {
	SaltSize                 int
	CostParameter            int
	BlockSize                int
	ParallelizationParameter int
}


func (p scryptOpts) DeriveKey(password, salt []byte, size int) (key []byte, params kDFParameters, err error) {
	//--
	key, err = scrypt.Key(password, salt, p.CostParameter, p.BlockSize, p.ParallelizationParameter, size)
	if(err != nil) {
		return nil, nil, err
	} //end if
	//--
	params = scryptParams{
		BlockSize:                p.BlockSize,
		CostParameter:            p.CostParameter,
		ParallelizationParameter: p.ParallelizationParameter,
		Salt:                     salt,
	}
	//--
	return key, params, nil
	//--
} //END FUNCTION


func (p scryptOpts) GetSaltSize() int {
	//--
	return p.SaltSize
	//--
} //END FUNCTION


func (p scryptOpts) OID() asn1.ObjectIdentifier {
	//--
	return oidScrypt
	//--
} //END FUNCTION


// #end
