package fndsa

// modified by unixman, allow just logn=9 (512) NIST Level 1 | logn=10 (1024) NIST Level 5 ; the rest of modes are insecure, may be used just for research purposes (theory) but not in practice

import (
	"errors"
	"io"

	"crypto"
	"crypto/rand"

	sha3 "github.com/unix-world/smartgo/crypto/sha3"
)

// Sign a message using a given signing key.
//
//	- rng is the random source to use (nil to use the OS RNG)
//	- skey is the signing key (private)
//	- ctx is the domain separation context
//	- id is the pre-hash function identifier
//	- data is pre-hashed message
//
// If id is 0, then the raw message itself is in data (no pre-hashing).
// If id is -1 (0xFFFFFFFF), then data must contain a message
// representative (64 bytes, see ComputeMu() and ComputeMuStart() to
// compute that value externally); in that case, the domain-separation
// context ctx is ignored.
//
// Using the OS RNG (i.e. setting rng to nil) is recommended. If an
// explicit random source is provided, then the caller MUST make sure that
// it provides sufficient entropy. Regardless, this function will apply
// "hedging" on the obtained entropy to ensure that security is maintained
// even if the source entropy is of poor quality.
//
// This function will reject any attempt at signing with a key using a
// non-standard degree; it will accept only the standard degrees (512
// and 1024).
func Sign(rng io.Reader, skey []byte, ctx DomainContext, id crypto.Hash, data []byte) ([]byte, error) {

	return sign_inner(9, 10, rng, skey, ctx, id, data)
}

/* unixman: disable weak modes
// Similar to [Sign], except that this function accepts only the non-standard
// weak degrees 4 to 256, which are meant for research and tests.
func SignWeak(rng io.Reader, skey []byte, ctx DomainContext, id crypto.Hash, data []byte) ([]byte, error) {

	return sign_inner(2, 8, rng, skey, ctx, id, data)
}
*/

// Inner signature function.
// If explicit_seed is not nil, then rng is ignored, and no hedging is
// applied.
func sign_inner(logn_min uint, logn_max uint, rng io.Reader, skey []byte, ctx DomainContext, id crypto.Hash, data []byte) ([]byte, error) {

	// Get degree from key.
	if len(skey) == 0 {
		return nil, errors.New("Invalid private key")
	}
	head1 := skey[0]
	if (head1 & 0xF0) != 0x50 {
		return nil, errors.New("Invalid private key")
	}
	logn := uint(head1 & 0x0F)
	if logn < logn_min || logn > logn_max {
		return nil, errors.New("Invalid private key")
	}
	if len(skey) != SigningKeySize(logn) {
		return nil, errors.New("Invalid private key")
	}

	// Compute the message representative mu.
	var mu []byte
	if id == 0xFFFFFFFF {
		if len(data) != 64 {
			return nil, errors.New("Invalid message representative length")
		}
		mu = data
	} else {
		hashed_vk, err := HashedVrfyKeyFromSignKey(skey)
		if err != nil {
			return nil, err
		}
		mu, err = ComputeMu(hashed_vk, ctx, id, data)
		if err != nil {
			return nil, err
		}
	}

	// If no RNG was provided, then we use the OS RNG.
	if rng == nil {
		rng = rand.Reader
	}

	// Make a 40-byte derived seed.
	var seed [40]byte
	// H(f,g) -> seed[]
	nbits := nbits_fg(logn)
	sh := sha3.NewShake256()
	sh.Write(skey[1:1 + (nbits << (logn - 2))])
	sh.Read(seed[:])
	// H(H(f,g) || mu || entropy) -> seed[]
	sh = sha3.NewShake256()
	sh.Write(seed[:])
	sh.Write(mu)
	_, err := io.ReadFull(rng, seed[:])
	if err != nil {
		return nil, err
	}
	sh.Write(seed[:])
	sh.Read(seed[:])

	// Decode key, yielding f, g and F.
	n := 1 << logn
	f := make([]int8, n)
	g := make([]int8, n)
	F := make([]int8, n)
	off := 1
	j, err := trim_i8_decode(logn, skey[off:], f, nbits_fg(logn))
	if err != nil {
		return nil, err
	}
	off += j
	j, err = trim_i8_decode(logn, skey[off:], g, nbits_fg(logn))
	if err != nil {
		return nil, err
	}
	off += j
	_, err = trim_i8_decode(logn, skey[off:], F, 8)
	if err != nil {
		return nil, err
	}

	// Recompute G and the public polynomial h:
	//    h = g/f mod X^n+1 mod q
	//    G = h*F mod X^n+1 mod q
	// We use h to reproduce the verifying key, which we hash.
	G := make([]int8, n)

	t0 := make([]uint16, n)
	t1 := make([]uint16, n)
	// t0 <- h = g/f
	mqpoly_small_to_int(logn, g, t0)
	mqpoly_small_to_int(logn, f, t1)
	mqpoly_int_to_ntt(logn, t0)
	mqpoly_int_to_ntt(logn, t1)
	if !mqpoly_div_ntt(logn, t0, t1) {
		// f is not invertible; the key is not valid
		return nil, errors.New("Invalid signing key (f not invertible)")
	}
	// t1 <- G = h*F
	mqpoly_small_to_int(logn, F, t1)
	mqpoly_int_to_ntt(logn, t1)
	mqpoly_mul_ntt(logn, t1, t0)
	mqpoly_ntt_to_int(logn, t1)
	if !mqpoly_int_to_small(logn, t1, G) {
		// coefficients of G are out-of-range
		return nil, errors.New("Invalid signing key (G is out-of-range)")
	}
	// Note: t0 contains h (in ntt representation), we could encode it
	// and rehash the verifying key, to check it against the stored value.
	// This check is not mandated by the NIST standard.

	// We can now proceed with the actual signing.
	tmp_i16 := make([]int16, n)
	tmp_u16 := t0
	tmp_f64 := make([]f64, n*9)
	sig := make([]byte, SignatureSize(logn))
	err = sign_core(logn, f, g, F, G, mu, seed[:], sig,
		tmp_i16, tmp_u16, tmp_f64)
	if err != nil {
		return nil, err
	}

	return sig, nil
}
