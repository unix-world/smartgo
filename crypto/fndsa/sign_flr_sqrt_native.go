
// f64_sqrt() computes a square root. This implementation calls the
// standard library implementation, which the compiler (gccgo) will
// hopefully translate into using the raw hardware opcode (TODO: check
// that it is true).

package fndsa

import (
	"math"
)

func f64_sqrt(x f64) f64 {
	return float64(math.Sqrt(x))
}
