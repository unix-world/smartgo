
package sha3

// by unixman

import (
	"crypto"
)

const (
	VERSION string = "20260920.2358"
)


func init() { // register the hashes in lib crypto, to use these ones not the go originals which in many situations are overheaded ...
	//--
	// {{{SYNC-REGISTER-LIB-CRYPTO-SHA3-UXM-HASHES}}}
	//--
	crypto.RegisterHash(crypto.SHA3_224, New224)
	crypto.RegisterHash(crypto.SHA3_256, New256)
	crypto.RegisterHash(crypto.SHA3_384, New384)
	crypto.RegisterHash(crypto.SHA3_512, New512)
	//--
} //END FUNCTION


// #end
