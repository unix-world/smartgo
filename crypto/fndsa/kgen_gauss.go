package fndsa

// (f,g) sampling (Gaussian distribution).

// q = 12289, n = 512
var KGDist_512 = []uint16{
	29543, 23286, 17574, 12669,  8706,  5692,  3535,  2083,  1164,
	  615,   308,   146,    65,    28,    11,     4,     1,
}

// q = 12289, n = 1024
var KGDist_1024 = []uint16{
	28207, 19623, 12472,  7198,  3753,  1761,
	  742,   280,    94,    28,     8,     2,
}

// Sample f (or g) from the provided SHAKE256-based PRNG. This function
// ensures that the sampled polynomial has odd parity.
func sample_f(logn uint, pc *shake256prng, f []int8) {
	n := 1 << logn
	var tab []uint16
	zz := 1
	switch logn {
	case 10:
		tab = KGDist_1024
	default:
		tab = KGDist_512
		zz = 1 << (9 - logn)
	}
	tab_len := len(tab)

	// We loop until we sample an odd-parity polynomial.
	parity := uint32(0)
	for i := 0; i < n; i++ {
		// Sample the value as an unsigned 32-bit word.
		aa := uint32(0)
		for t := 0; t < zz; t++ {
			u := uint32(pc.next_u16())
			v := u >> 1
			// We add 2^16 to a for each table element which is greater than v.
			a := uint32(0)
			for j := 0; j < tab_len; j++ {
				a -= (v - uint32(tab[j])) & uint32(0xFFFF0000)
			}
			// Apply the sign bit (lsb of u).
			a -= (a << 1) & -(u & 1)
			aa += a
		}

		// Sampled value is in the top 16 bits of aa; which shift them down,
		// with sign extention.
		ai := int32(aa) >> 16

		// At low (test) degrees, samples may exceed the encodable range
		// [-127,+127], which we cannot tolerate.
		if ai < -127 || ai > +127 {
			i--
			continue
		}
		f[i] = int8(ai)

		// We resample the last element if the total polynomial parity
		// is not odd.
		if i == (n - 1) {
			if ((parity ^ uint32(ai)) & 1) != 1 {
				i--
				continue
			}
		} else {
			parity ^= uint32(ai)
		}
	}
}
