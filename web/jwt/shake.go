
package jwt

// by unixman, uses SHA3-SHAKE128 / SHA3-SHAKE256
// r.20260922.2358

import (
	"errors"

	"encoding/base64"

	"github.com/unix-world/smartgo/crypto/sha3"
) // {{{SYNC-REGISTER-LIB-CRYPTO-SHA3-UXM-HASHES}}}

const ( // make it 2x as SHA2/SHA3 length
	shake256HashLen uint16 = 64 * 4 // capacity is: 1088 + 512 = 1600 ; limiting the length SHAKE256 to 1088 bits is standard practice in computer science and cryptography when you want to maximize performance and avoid running extra permutation cycles ; the internal Block Rate limit before permute is 1088 ; after this limit runs slower
	shake128HashLen uint16 = 32 * 4 // capacity is: 1344 + 256 = 1600 ; limiting the length SHAKE128 to 1344 bits is standard practice in computer science and cryptography when you want to maximize performance and avoid running extra permutation cycles ; the internal Block Rate limit before permute is 1344 ; after this limit runs slower

	nullByte string = "\x00" // THE NULL BYTE character \x00 or \000
)

// SigningMethodSHAKE implements the SHA3-SHAKE 128/256 family of signing methods.
// Expects key type of []byte for both signing and validation
type SigningMethodSHAKE struct {
	Name string
}

// Specific instances for HS256 and company
var (
	SigningMethodSHAKE128  *SigningMethodSHAKE
	SigningMethodSHAKE256  *SigningMethodSHAKE
)

func init() {

	// SHAKE128
	SigningMethodSHAKE128 = &SigningMethodSHAKE{"SHAKE128X"}
	RegisterSigningMethod(SigningMethodSHAKE128.Alg(), func() SigningMethod {
		return SigningMethodSHAKE128
	})

	// SHAKE256
	SigningMethodSHAKE256 = &SigningMethodSHAKE{"SHAKE256X"}
	RegisterSigningMethod(SigningMethodSHAKE256.Alg(), func() SigningMethod {
		return SigningMethodSHAKE256
	})

}

func (m *SigningMethodSHAKE) Alg() string {
	return m.Name
}

// Verify implements token verification for the SigningMethod. Returns nil if the signature is valid.
func (m *SigningMethodSHAKE) Verify(signingString string, signature string, key interface{}) error {
	defer panicHandler() // by unixman

	// Verify the key is the right type
	var keyBytes []byte
	var ok bool
	keyBytes, ok = key.([]byte)
	if !ok {
		return ErrInvalidKeyType
	}

	// Decode signature, for comparison
	sig, err := DecodeSegment(signature)
	if err != nil {
		return err
	}

	var prepStr string = signingString + nullByte + string(keyBytes)
	switch m.Name {
		case "SHAKE128X":
			if(string(sig) == shake128B64sZ1344(prepStr)) {
				return nil
			}
			break
		case "SHAKE256X":
			if(string(sig) == shake256B64sZ1088(prepStr)) {
				return nil
			}
			break
		default:
			// N/A
	}

	return ErrHashUnavailable
}

// Sign implements token signing for the SigningMethod.
// Key must be []byte
func (m *SigningMethodSHAKE) Sign(signingString string, key interface{}) (string, error) {
	defer panicHandler() // by unixman

	keyBytes, ok := key.([]byte)
	if !ok {
		return "", ErrInvalidKeyType
	}

	var hashed string = ""

	var prepStr string = signingString + nullByte + string(keyBytes)
	switch m.Name {
		case "SHAKE128X":
			hashed = shake128B64sZ1344(prepStr)
			break
		case "SHAKE256X":
			hashed = shake256B64sZ1088(prepStr)
			break
		default:
			return "", ErrHashUnavailable
	}

	if(hashed == "") {
		return "", errors.New("Shake Hash is Empty")
	}

	return EncodeSegment([]byte(hashed)), nil
}


func shake128B64sZ1344(str string) string {
	//--
	const size uint16 = shake128HashLen // use the max optimal length of SHAKE128
	//--
	hash := sha3.NewShake128()
	//--
	hash.Write([]byte(str))
	//--
	sum := make([]byte, size)
	hash.Read(sum)
	//--
	return base64.StdEncoding.EncodeToString(sum)
	//--
} //END FUNCTION


func shake256B64sZ1088(str string) string {
	//--
	const size uint16 = shake256HashLen // use the max optimal length of SHAKE256
	//--
	hash := sha3.NewShake256()
	//--
	hash.Write([]byte(str))
	//--
	sum := make([]byte, size)
	hash.Read(sum)
	//--
	return base64.StdEncoding.EncodeToString(sum)
	//--
} //END FUNCTION


// #end
