
package fndsa

// original project: github.com/pornin/go-fn-dsa

//--
// FN-DSA-512 (NIST Level 1): Degree(N)  512 ; logN =  9
// FN-DSA-512 (NIST Level 5): Degree(N) 1024 ; logN = 10
//--

import (
	"crypto"
)

const (
	VERSION string = "20260918.2358"
)


func SignIdRaw() crypto.Hash {
	//--
	return crypto.Hash(0) // using this method will sign the raw data ; other modes can use by example to sha3.New512 to sign not the raw data but the SHA-3 hash of the data ...
	//--
} //END FUNCTION


// #end
