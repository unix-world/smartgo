package internal

const (
	Mode = "MAYO_2"

	N = 78
	M = 64
	O = 18
	K = 4

	KeySeedSize = 24
	DigestSize  = 32
)

var Tail = [5]uint8{8, 0, 2, 8, 0}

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

/*

// update by unixman # r.20260922 ; worst than original, too many paddings as AAA in keys ; reverted to original
// github.com/mikelodder7/mayo/blob/main/src/params.rs
// NIST Round 3 (pre-release) ; crashes with final NIST Round 3 params ...

const (
	Mode = "MAYO_2"

	N = 96 // n
	M = 64 // m
	O = 16 // o
	K =  4 // k

	KeySeedSize = 24 // sk_seed_bytes
	DigestSize  = 32 // digest_bytes
)

var Tail = [5]uint8{8, 0, 2, 8, 0} // f_tail

const (
	V      =     40 // v_bytes  ; = N - O
	OSize  =    640 // O_bytes
	P1Size = 103680 // P1_bytes
	P2Size =  40960 // P2_bytes
	P3Size =   4352 // P3_bytes

	VSize = (V + 1) / 2 // +1 to round up

	SignatureSize     = 216 // sig_bytes
	PublicKeySeedSize =  16 // pk_seed_bytes

	PrivateKeySize    = KeySeedSize 				// csk_bytes  =   24
	PublicKeySize     = PublicKeySeedSize + P3Size 	// cpk_bytes  = 4368
	SaltSize          = KeySeedSize 				// salt_bytes =   24

	// P denotes the number of uint64 words required to fit M GF16 elements
	P = M / 16 // m_vec_limbs = 4 ; MAYO_2_q = 16
)

*/

