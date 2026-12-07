package internal

// original params, crashes with final NIST Round 3 params, incl. Pre-Release ...

const (
	Mode = "MAYO_3"

	N =  99 // n
	M =  96 // m
	O =  10 // o
	K =  11 // k

	KeySeedSize = 32 // sk_seed_bytes
	DigestSize  = 48 // digest_bytes
)

var Tail = [5]uint8{2, 2, 0, 2, 0} // f_tail

const (
	V = N - O

	// The division by 2 converts the number of nibbles to bytes (when packed together).
	// We don't explicitly round up beause given parameters ensure this will not happen.
	OSize  = V * O / 2                 // O is a V*O matrix of GF(16)
	P1Size = (V * (V + 1) / 2) * M / 2 // P1 consists of M V*V triangular matrices
	P2Size = V * O * M / 2
	P3Size = (O * (O + 1) / 2) * M / 2 // P3 consists of M O*O triangular matrices

	VSize = (V + 1) / 2 // +1 to round up

	SignatureSize = (K*N+1)/2 + SaltSize

	PublicKeySeedSize = 16

	PrivateKeySize = KeySeedSize
	PublicKeySize  = PublicKeySeedSize + P3Size

	SaltSize = KeySeedSize

	// P denotes the number of uint64 words required to fit M GF16 elements
	P = M / 16
)
