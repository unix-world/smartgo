
package ecdsa_det

// adapted by unixman # r.20260921

import (
	"math/big"

	"io"

	"crypto/elliptic"
	"crypto/ecdsa"
)


// Generates an ECDSA key deterministically from a random stream in a way compatible with Go 1.19's ecdsa.GenerateKey.
// It uses the procedure given in FIPS 186-5, Appendix A.2.1.
// Note that ECDSALegacy may leak bits of the key through timing side-channels.
func GenerateLegacyKey(c elliptic.Curve, rand io.Reader) (*ecdsa.PrivateKey, error) { // unixman: renamed from ECDSALegacy
	//--
	params := c.Params()
	//--
	// Note that for P-521 this will actually be 63 bits more than the order, as
	// division rounds down, but the extra bit is inconsequential and we want to
	// retain compatibility with Go 1.19 as was implemented.
	b := make([]byte, params.N.BitLen()/8+8)
	_, err := io.ReadFull(rand, b)
	if(err != nil) {
		return nil, err
	} //end if
	//--
	one := big.NewInt(1)
	x := new(big.Int).SetBytes(b)
	n := new(big.Int).Sub(params.N, one)
	x.Mod(x, n)
	x.Add(x, one)
	//--
	return privateKey(c, x.FillBytes(make([]byte, (params.N.BitLen()+7)/8)))
	//--
} //END FUNCTION


func privateKey(curve elliptic.Curve, d []byte) (*ecdsa.PrivateKey, error) {
	//--
	priv := new(ecdsa.PrivateKey)
	priv.PublicKey.Curve = curve
	priv.D = new(big.Int).SetBytes(d)
	priv.PublicKey.X, priv.PublicKey.Y = curve.ScalarBaseMult(d)
	//--
	return priv, nil
	//--
} //END FUNCTION


// #end
