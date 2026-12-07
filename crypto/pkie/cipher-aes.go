
package pkie

// r.20260922
// insipred from: github.com/youmark/pkcs8 # License: MIT
// (c) 2026-present unix-world.org
// License: BSD

import (
	"crypto/aes"
	"encoding/asn1"
)

var (
	oidAES256CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidAES256GCM = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46} // default
)


func init() {
	//--
	registerCipher(oidAES256CBC, func() Cipher {
		return AES256CBC
	})
	//--
	registerCipher(oidAES256GCM, func() Cipher {
		return AES256GCM
	})
	//--
} //END FUNCTION


// AES256CBC is the 256-bit key AES cipher in CBC mode.
var AES256CBC = cipherWithBlock{
	ivSize:   aes.BlockSize,
	keySize:  32,
	newBlock: aes.NewCipher,
	oid:      oidAES256CBC,
}


// AES256GCM is the 256-bit key AES cipher in GCM mode.
var AES256GCM = cipherWithBlock{
	ivSize:   aes.BlockSize,
	keySize:  32,
	newBlock: aes.NewCipher,
	oid:      oidAES256GCM,
}


// #end
