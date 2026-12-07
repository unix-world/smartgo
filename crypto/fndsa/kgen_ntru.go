package fndsa

// NTRU equation solving.
//
// Given small polynomials f and g, solving the NTRU equation means finding
// small polynomials F and G such that f*G - g*F = q (modulo X^n+1).
//
// The implementation requires that f and g have odd parity. It may find
// a solution only if the resultants of f and g, respectively, with X^n+1
// are prime to each other. Even when a solution mathematically exists, the
// implementation may fail to find it. In general, when a solution exists,
// there are several, which are not trivially derived from each other; it
// is unspecified which solution is returned (however, this code is
// deterministic and will always return the same solution for a given (f,g)
// input).

var max_bl_small = []uint16{
	1, 1, 2, 3, 4, 8, 14, 27, 53, 104, 207,
}
var max_bl_large = []uint16{
	1, 2, 3, 6, 11, 21, 40, 78, 155, 308,
}
var word_win = []uint16{
	1, 1, 2, 2, 2, 3, 3, 4, 5, 7,
}
var min_save_fg = []uint16{
	0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 4,
}

func alloc(tmp []uint32, off int, sz int) ([]uint32, int) {
	return tmp[off : off+sz], off + sz
}

// Convert source f and g into RNS+NTT, at the start of the provided tmp[]
// (one word per coefficient).
func make_fg_zero(logn uint, f []int8, g []int8, tmp []uint32) {
	n := 1 << logn
	ft, off := alloc(tmp, 0, n)
	gt, off := alloc(tmp, off, n)
	gm := tmp[off:]
	p := primes[0].p
	p0i := primes[0].p0i
	poly_mp_set_small(logn, ft, f, p)
	poly_mp_set_small(logn, gt, g, p)
	mp_mkgm(logn, gm, primes[0].g, p, p0i)
	mp_NTT(logn, ft, gm, p, p0i)
	mp_NTT(logn, gt, gm, p, p0i)
}

// One step of computing (f,g) at a given depth.
//
//	Input: (f,g) of degree 2^(logn_top-depth)
//	Output: (f',g') of degree 2^(logn_top-(depth+1))
//
// Input and output values are at the start of tmp[], in RNS+NTT notation.
//
// RAM USAGE: 3*(2^logn_top) (at most)
// (assumptions: max_bl_small[0] = max_bl_small[1] = 1, max_bl_small[2] = 2) */
func make_fg_step(logn_top uint, depth uint, tmp []uint32) {
	logn := logn_top - depth
	n := 1 << logn
	hn := n >> 1
	slen := int(max_bl_small[depth])
	tlen := int(max_bl_small[depth+1])

	// Layout:
	//   fd    output f' (hn*tlen)
	//   gd    output g' (hn*tlen)
	//   fs    source (n*slen)
	//   gs    source (n*slen)
	//   t1    NTT support (n)
	//   t2    extra (max(n, slen - n))
	fd, off := alloc(tmp, 0, hn*tlen)
	gd, off := alloc(tmp, off, hn*tlen)
	fgs, off := alloc(tmp, off, 2*n*slen)
	fs := fgs[:n*slen]
	gs := fgs[n*slen:]
	off_t1 := off
	t1, off := alloc(tmp, off, n)
	t2 := tmp[off:]
	copy(fgs, tmp)

	// First slen words: we use the input values directly, and apply
	// inverse NTT as we go, so that we get the sources in RNS (non-NTT).
	for i := 0; i < slen; i++ {
		p := primes[i].p
		p0i := primes[i].p0i
		r2 := primes[i].r2
		ks := i * n
		kd := i * hn
		for j := 0; j < hn; j++ {
			fd[kd+j] = mp_mmul(
				mp_mmul(fs[ks+2*j], fs[ks+2*j+1], p, p0i),
				r2, p, p0i)
			gd[kd+j] = mp_mmul(
				mp_mmul(gs[ks+2*j], gs[ks+2*j+1], p, p0i),
				r2, p, p0i)
		}
		mp_mkigm(logn, t1, primes[i].ig, p, p0i)
		mp_iNTT(logn, fs[ks:], t1, p, p0i)
		mp_iNTT(logn, gs[ks:], t1, p, p0i)
	}

	// Now that fs and gs are in RNS, rebuild their plain integer
	// coefficients.
	zint_rebuild_CRT(fgs, slen, n, 2, true, tmp[off_t1:])

	// Remaining output words.
	for i := slen; i < tlen; i++ {
		p := primes[i].p
		p0i := primes[i].p0i
		r2 := primes[i].r2
		rx := mp_Rx31(slen, p, p0i, r2)
		mp_mkgm(logn, t1, primes[i].g, p, p0i)
		kd := i * hn

		for j := 0; j < n; j++ {
			t2[j] = zint_mod_small_signed(fs[j:], slen, n, p, p0i, r2, rx)
		}
		mp_NTT(logn, t2, t1, p, p0i)
		for j := 0; j < hn; j++ {
			fd[kd+j] = mp_mmul(
				mp_mmul(t2[2*j], t2[2*j+1], p, p0i), r2, p, p0i)
		}

		for j := 0; j < n; j++ {
			t2[j] = zint_mod_small_signed(gs[j:], slen, n, p, p0i, r2, rx)
		}
		mp_NTT(logn, t2, t1, p, p0i)
		for j := 0; j < hn; j++ {
			gd[kd+j] = mp_mmul(
				mp_mmul(t2[2*j], t2[2*j+1], p, p0i), r2, p, p0i)
		}
	}
}

// Compute (f,g) at a specified depth, in RNS+NTT notation.
// Computed values are stored at the start of the provided tmp[] (slen
// words per coefficient).
//
// This function is for depth < logn_top. For the deepest layer, use
// make_fg_deepest().
//
// RAM USAGE: 3*(2^logn_top)
func make_fg_intermediate(logn_top uint,
	f []int8, g []int8, depth uint, tmp []uint32) {

	make_fg_zero(logn_top, f, g, tmp)
	for d := uint(0); d < depth; d++ {
		make_fg_step(logn_top, d, tmp)
	}
}

// Compute (f,g) at the deepest level (i.e. get Res(f,X^n+1) and
// Res(g,X^n+1)). Intermediate (f,g) values (below the save threshold)
// are copied at the end of tmp (of size save_off words).
//
// If f is not invertible modulo X^n+1 and modulo p = 2147473409, then
// this function returns false and nothing else is computed. Otherwise it
// returns true.
func make_fg_deepest(logn_top uint,
	f []int8, g []int8, tmp []uint32, sav_off int) bool {

	make_fg_zero(logn_top, f, g, tmp)

	// f is now in RNS+NTT, so we can test its invertibility (mod p)
	// by simply checking that all NTT coefficients are non-zero.
	// (This invertibility allows recovering of G from f, g and F
	// by working modulo p = 2147473409. It is not actually necessary
	// since the recovery of G is normally done modulo q = 12289, but
	// it was done in the original ntrugen code, so it is maintained
	// here for full compatibility of test vectors.)
	n := 1 << logn_top
	b := uint32(0)
	for i := 0; i < n; i++ {
		b |= tmp[i] - 1
	}
	if (b >> 31) != 0 {
		return false
	}

	for d := uint(0); d < logn_top; d++ {
		make_fg_step(logn_top, d, tmp)

		// make_fg_step() computes the (f,g) for depth d+1; we
		// save that value if d+1 is at least at the save
		// threshold, but is not the deepest level.
		d2 := d + 1
		if d2 < logn_top && d2 >= uint(min_save_fg[logn_top]) {
			slen := int(max_bl_small[d2])
			fglen := slen << (logn_top + 1 - d2)
			sav_off -= fglen
			copy(tmp[sav_off:], tmp[:fglen])
		}
	}
	return true
}

// Solve the NTRU equation at the deepest level. This computes the
// integers F and G such that Res(f,X^n+1)*G - Res(g,X^n+1)*F = q.
// The two integers are written into tmp[].
//
// Returned value: true on success, false on error.
//
// RAM USAGE: max(3*(2^logn_top), 8*max_bl_small[depth])
func solve_NTRU_deepest(logn_top uint, f []int8, g []int8, tmp []uint32) bool {
	// Get (f,g) at the deepest level (i.e. Res(f,X^n+1) and Res(g,X^n+1)).
	// Obtained (f,g) are in RNS+NTT (since degree n = 1, this is
	// equivalent to RNS).
	if !make_fg_deepest(logn_top, f, g, tmp, 5<<logn_top) {
		return false
	}

	// Reorganize memory:
	//    Fp   output F (slen)
	//    Gp   output G (slen)
	//    fp   Res(f,X^n+1) (slen)
	//    gp   Res(g,X^n+1) (slen)
	//    t1   rest of temporary
	slen := int(max_bl_small[logn_top])
	Fp, off := alloc(tmp, 0, slen)
	Gp, off := alloc(tmp, off, slen)
	fgp, off := alloc(tmp, off, 2*slen)
	fp := fgp[:slen]
	gp := fgp[slen:]
	t1 := tmp[off:]
	copy(fgp, tmp)

	// Convert back the resultants into plain integers.
	zint_rebuild_CRT(fgp, slen, 1, 2, false, t1)

	// Apply the binary GCD to get a solution (F,G) such that:
	//   f*G - g*F = 1
	if !zint_bezout(Gp, Fp, fp, gp, slen, t1) {
		return false
	}

	// Multiply the obtained (F,G) by q to get a proper solution:
	//   f*G - g*F = q
	// We only multiply F, since G is discarded.
	if zint_mul_small(Fp, slen, q) != 0 {
		return false
	}
	return true
}

// We use poly_sub_scaled() when log(n) < min_logn_fgntt, and
// poly_sub_scaled_ntt() when log(n) >= min_logn_fgntt. The NTT variant
// is faster at large degrees, but not at small degrees.
const min_logn_fgntt = uint(4)

// Solving the NTRU equation, intermediate level.
// Input is (F,G) from one level deeper (half-degree), in plain
// representation, at the start of tmp[]; output is (F,G) from this
// level, written at the start of tmp[].
//
// Returned value: true on success, false on error.
func solve_NTRU_intermediate(logn_top uint,
	f []int8, g []int8, depth uint, tmp []uint32, tmp_fxr []fxr) bool {

	logn := logn_top - depth
	n := 1 << logn
	hn := n >> 1

	// slen   size for (f,g) at this level (also output (F,G))
	// llen   size for unreduced (F,G) at this level
	// dlen   size for input (F,G) from deeper level
	// Note: we always have llen >= dlen
	slen := int(max_bl_small[depth])
	llen := int(max_bl_large[depth])
	dlen := int(max_bl_small[depth+1])

	// Fd   F from deeper level (dlen*hn)
	// ft   f from this level (slen*n)
	// gt   g from this level (slen*n)
	Fd, off := alloc(tmp, 0, dlen*hn)
	fgt := tmp[off:]

	// Get (f,g) for this level (in RNS+NTT).
	if depth < uint(min_save_fg[logn_top]) {
		make_fg_intermediate(logn_top, f, g, depth, fgt)
	} else {
		sav_off := 5 << logn_top
		for d := uint(min_save_fg[logn_top]); d <= depth; d++ {
			sav_off -= int(max_bl_small[d]) << (logn_top + 1 - d)
		}
		copy(fgt[:2*slen*n], tmp[sav_off:])
	}

	// Move buffers so that we have room for the unreduced F at
	// this level.
	//   Ft   F from this level (unreduced) (llen*n)
	//   ft   f from this level (slen*n)
	//   gt   g from this level (slen*n)
	//   Fd   F from deeper level (dlen*hn)
	Ft, off := alloc(tmp, 0, n*llen)
	copy(tmp[off:], fgt[:2*n*slen])
	off_ft := off
	fgt, off = alloc(tmp, off, 2*n*slen)
	ft := fgt[:n*slen]
	gt := fgt[n*slen:]
	off_Fd := off
	Fd, off = alloc(tmp, off, dlen*hn)
	t1 := tmp[off:]
	copy(tmp[off_Fd:], tmp[:hn*dlen])

	// Convert Fd to RNS, with output temporarily stored in Ft. Fd has
	// degree hn only; we store the values for each modulus p in the
	// _last_ hn slots of the n-word line for that modulus.
	for i := 0; i < llen; i++ {
		p := primes[i].p
		p0i := primes[i].p0i
		r2 := primes[i].r2
		rx := mp_Rx31(dlen, p, p0i, r2)
		kt := i*n + hn
		for j := 0; j < hn; j++ {
			Ft[kt+j] = zint_mod_small_signed(Fd[j:], dlen, hn, p, p0i, r2, rx)
		}
	}

	// Fd is no longer needed.
	t1 = tmp[off_Fd:]

	// Compute F (unreduced) modulo sufficiently many small primes.
	// We also un-NTT (f,g) as we go; when slen primes have been
	// processed, we obtain (f,g) in RNS, and we apply the CRT to
	// get (f,g) in plain representation.
	for i := 0; i < llen; i++ {
		// If we have processed exactly slen primes, then (f,g)
		// are in RNS, and we can rebuild them.
		if i == slen {
			zint_rebuild_CRT(fgt, slen, n, 2, true, t1)
		}

		p := primes[i].p
		p0i := primes[i].p0i
		r2 := primes[i].r2

		// Memory layout: we keep Ft, ft and gt; we append:
		//   gm    NTT support (n)
		//   igm   iNTT support (n)
		//   gx    temporary g mod p (NTT) (n)
		gm, off := alloc(t1, 0, n)
		igm, off := alloc(t1, off, n)
		gx := t1[off:]
		mp_mkgmigm(logn, gm, igm, primes[i].g, primes[i].ig, p, p0i)
		if i < slen {
			copy(gx, gt[i*n:])
			mp_iNTT(logn, ft[i*n:], igm, p, p0i)
			mp_iNTT(logn, gt[i*n:], igm, p, p0i)
		} else {
			rx := mp_Rx31(slen, p, p0i, r2)
			for j := 0; j < n; j++ {
				gx[j] = zint_mod_small_signed(gt[j:], slen, n, p, p0i, r2, rx)
			}
			mp_NTT(logn, gx, gm, p, p0i)
		}

		// We have F from deeper level in Ft, in RNS. We apply the
		// NTT modulo p.
		Fe := Ft[i*n:]
		mp_NTT(logn-1, Fe[hn:], gm, p, p0i)

		// Compute F (unreduced) modulo p.
		for j := 0; j < hn; j++ {
			ga := gx[(j<<1)+0]
			gb := gx[(j<<1)+1]
			mFp := mp_mmul(Fe[j+hn], r2, p, p0i)
			Fe[(j<<1)+0] = mp_mmul(gb, mFp, p, p0i)
			Fe[(j<<1)+1] = mp_mmul(ga, mFp, p, p0i)
		}

		// We want the new (F,G) in RNS only (no NTT).
		mp_iNTT(logn, Fe, igm, p, p0i)
	}

	// Edge case: if slen == llen, then we have not rebuilt (f,g)
	// into plain representation yet, so we do it now.
	if slen == llen {
		zint_rebuild_CRT(fgt, slen, n, 1, true, t1)
	}

	// We now have the unreduced F in RNS. We rebuild its
	// plain representation.
	zint_rebuild_CRT(Ft, llen, n, 1, true, t1)

	// We now reduce these F with Babai's nearest plane
	// algorithm. The reduction conceptually goes as follows:
	//   k <- round((F*adj(f) + G*adj(g))/(f*adj(f) + g*adj(g)))
	//   (F, G) <- (F - k*f, G - k*g)
	// We only have F; however, G is such that:
	//   f*G - g*F = q
	// hence:
	//   G = (q + g*F)/f
	// which we can move into the expression of k, which simplifies into:
	//   k = round(F/f + q*adj(g)/(f*(f*adj(f) + g*adj(g))))
	// The second part only depends on f and g; moreover, it is
	// heuristically negligible, i.e. we can compute an approximate
	// value of k as:
	//   k = round(F/f)
	// In practice, this approximation is good enough for our purposes,
	// which is to let the algorithm keep going (at the end, a less
	// approximate k is used to finish up the values).
    //
	// We use fixed-point approximations of f and F to get a value k
	// as a small polynomial with scaling; we then apply k on the
	// full-width polynomial. Each iteration "shaves" a few bits off F.
    //
	// We apply the process sufficiently many times to reduce F
	// to the size of f with a reasonable probability of success.
	// Since we want full constant-time processing, the number of
	// iterations and the accessed slots work on some assumptions on
	// the sizes of values (sizes have been measured over many samples,
	// and a margin of 5 times the standard deviation). */

	// If depth is at least 2, and we will use the NTT to subtract
	// k*f from F, then we will need to convert f to NTT over
	// slen+1 words, which requires an extra word to ft.
	use_sub_ntt := depth > uint(1) && logn >= min_logn_fgntt
	slen_adj := slen
	if use_sub_ntt {
		slen_adj += 1
	}

	// New layout:
	//   Ft    F from this level (unreduced) (llen*n)
	//   ft    f from this level (slen*n) (+n if use_sub_ntt)
	// In tmp_fxr:
	//   rt3   (n)
	rt3 := tmp_fxr[:n]

	// We consider only the top rlen words of f.
	rlen := int(word_win[depth])
	if rlen > slen {
		rlen = slen
	}
	blen := slen - rlen
	scale_fg := uint32(blen) * 31
	scale_FG := uint32(llen) * 31

	// Convert f and g into fixed-point approximations, in rt3 and rt4,
	// respectively. They are scaled down by 2^(scale_fg + scale_x).
	// scale_fg is public (it depends only on the recursion depth), but
	// scale_x comes from a measurement on the actual values of (f,g) and
	// is thus secret.
	//
	// The value scale_x is adjusted so that the largest coefficient is
	// close to, but lower than, some limit t (in absolute value). The
	// limit t is chosen so that f*adj(f) + g*adj(g) does not overflow,
	// i.e. all coefficients must remain below 2^31.
	//
	// Let n be the degree; we know that n <= 2^10. The squared norm
	// of a polynomial is the sum of the squared norms of the
	// coefficients, with the squared norm of a complex number being
	// the product of that number with its complex conjugate. If all
	// coefficients of f are less than t (in absolute value), then
	// the squared norm of f is less than n*t^2. The squared norm of
	// FFT(f) (f in FFT representation) is exactly n times the
	// squared norm of f, so this leads to n^2*t^2 as a maximum
	// bound. adj(f) has the same norm as f. This implies that each
	// complex coefficient of FFT(f) has a maximum squared norm of
	// n^2*t^2 (with a maximally imbalanced polynomial with all
	// coefficient but one being zero). The computation of f*adj(f)
	// exactly is, in FFT representation, the product of each
	// coefficient with its conjugate; thus, the coefficients of
	// f*adj(f), in FFT representation, are at most n^2*t^2.
	//
	// Since we want the coefficients of f*adj(f) not to exceed
	// 2^31, we need n^2*t^2 <= 2^30, i.e. n*t <= 2^15.5. We can adjust t
	// accordingly (called scale_t in the code below). We also need to
	// take care that t must not exceed scale_x. Approximation of f and
	// g are extracted with scale scale_fg + scale_x - scale_t, and
	// later fixed by dividing them by 2^scale_t.
	scale_x := poly_max_bitlength(logn, ft[blen*n:], rlen)
	scale_t := uint32(15 - logn)
	scale_t ^= (scale_t ^ scale_x) & tbmask(scale_x-scale_t)
	scdiff := scale_x - scale_t

	poly_big_to_fixed(logn, rt3, ft[blen*n:], rlen, scdiff)

	// rt3 <- adj(f)/(f*adj(f))
	vect_FFT(logn, rt3)
	vect_inv_mul2e_fft(logn, rt3, scale_t)

	// New layout:
	//   Ft    F from this level (unreduced) (llen*n)
	//   ft    f from this level (slen*n) (+n if use_sub_ntt)
	//   k     n
	//   t2    3*n
	// In tmp_fxr:
	//   rt3   (n)
	//   rt1   (n)
	//
	// In the C implementation, tmp_fxr shares the same space as
	// tmp: rt3 starts right after gt; k and t2 share the same area
	// as rt1 and rt2. Moreover, ft and gt are removed at depth 1.
	// Since here the spaces are separate, we do not need this area
	// sharing.
	ft, off = alloc(tmp, off_ft, n * slen_adj)
	k, off := alloc(tmp, off, n)
	t2 := tmp[off:]
	rt1 := tmp_fxr[n:]

	// If we are going to use poly_sub_scaled_ntt(), then we convert
	// f and g to the NTT representation. Since poly_sub_scaled_ntt()
	// itself will use more than n*(slen+2) words in t2[], we can do
	// the same here.
	if use_sub_ntt {
		slen_adj := slen + 1
		gm := t2[:n]
		tn := t2[n:]
		for i := 0; i < slen_adj; i++ {
			p := primes[i].p
			p0i := primes[i].p0i
			r2 := primes[i].r2
			rx := mp_Rx31(slen, p, p0i, r2)
			mp_mkgm(logn, gm, primes[i].g, p, p0i)
			for j := 0; j < n; j++ {
				tn[(i<<logn)+j] = zint_mod_small_signed(
					ft[j:], slen, n, p, p0i, r2, rx)
			}
			mp_NTT(logn, tn[(i<<logn):], gm, p, p0i)
		}
		copy(ft, tn[:slen_adj*n])
	}

	// Reduce F repeatedly.
	FGlen := llen
	var reduce_bits uint32
	switch logn_top {
	case 9:
		reduce_bits = 9
	case 10:
		reduce_bits = 8
	default:
		reduce_bits = 10
	}
	for {
		// Convert the current F into fixed-point. We want
		// to apply scaling scale_FG + scale_x.
		sch, toff := divrem31(scale_FG)
		tlen := int(sch)
		poly_big_to_fixed(logn, rt1,
			Ft[tlen*n:], FGlen-tlen, scale_x+toff)

		// rt1 <- (F*adj(f)) / (f*adj(f))
		vect_FFT(logn, rt1)
		vect_mul_fft(logn, rt1, rt3)
		vect_iFFT(logn, rt1)

		// k <- round(rt1)
		for i := 0; i < n; i++ {
			k[i] = uint32(fxr_round(rt1[i]))
		}

		// f are scaled by scale_fg + scale_x
		// F are scaled by scale_FG + scale_x
		// Thus, k is scaled by scale_FG - scale_fg, which is public.
		scale_k := scale_FG - scale_fg
		if depth == 1 {
			poly_sub_kf_scaled_depth1(logn_top, Ft, FGlen, k, scale_k, f, t2)
		} else if use_sub_ntt {
			poly_sub_scaled_ntt(logn, Ft, FGlen, ft, slen,
				k, scale_k, t2)
		} else {
			poly_sub_scaled(logn, Ft, FGlen, ft, slen, k, scale_k)
		}

		// We now assume that F and G have shrunk by at least
		// reduce_bits. We adjust FGlen accordinly.
		if scale_FG <= scale_fg {
			break
		}
		if scale_FG <= (scale_fg + reduce_bits) {
			scale_FG = scale_fg
		} else {
			scale_FG -= reduce_bits
		}
		for FGlen > slen &&
			31*(FGlen-slen) > int(scale_FG-scale_fg+30) {
			// We decrement FGlen; when we do so, we check that it does
			// not damage any of the values, i.e. that the removed words
			// are redundant with the remaining words. In practice, this
			// test reliably catches reduction failures early enough.
			FGlen--
			xo := (FGlen - 1) << logn
			for i := 0; i < n; i++ {
				sw := -(Ft[xo + i] >> 30) >> 1
				if Ft[xo + n + i] != sw {
					return false
				}
			}
		}
	}

	// Output F is already in the right place.
	return true
}

// Solving the NTRU equation, top recursion level. This is a specialized
// variant for solve_NTRU_intermediate() with depth == 0, for lower RAM
// usage and faster operation.
//
// Returned value: true on success, false on error.
func solve_NTRU_depth0(logn uint,
	f []int8, g []int8, tmp []uint32, tmp_fxr []fxr) bool {

	n := 1 << logn
	hn := n >> 1

	// At depth 0, all values fit on 30 bits, so we work with a
	// single modulus p.
	p := primes[0].p
	p0i := primes[0].p0i
	r2 := primes[0].r2

	// On input, Fd from upper level (hn words) is that the start of tmp[].
	t1, off := alloc(tmp, 0, n)
	t2, off := alloc(tmp, off, n)
	t3, off := alloc(tmp, off, n)
	t4, off := alloc(tmp, off, n)
	t5 := tmp[off:]

	// Convert Fd to RNS+NTT, into t3.
	gm := t4
	mp_mkgm(logn, gm, primes[0].g, p, p0i)
	poly_mp_set(logn-1, t1, p)
	mp_NTT(logn-1, t1, gm, p, p0i)
	copy(t3[:hn], t1[:hn])

	/* Compute F (unreduced, RNS+NTT) into t1. */
	poly_mp_set_small(logn, t2, g, p)
	mp_NTT(logn, t2, gm, p, p0i)
	for i := 0; i < hn; i++ {
		ga := t2[(i << 1) + 0]
		gb := t2[(i << 1) + 1]
		mF := mp_mmul(t3[i], r2, p, p0i)
		t1[(i << 1) + 0] = mp_mmul(gb, mF, p, p0i)
		t1[(i << 1) + 1] = mp_mmul(ga, mF, p, p0i)
	}

	// Layout:
	//   t1   F (unreduced, RNS+NTT)
	//   t2   g (RNS+NTT)
	//   t3   free
	//   t4   gm (NTT support)
	//   t5   free

	// Convert f to RNS+NTT. Since we are going to divide by f modulo p,
	// we also need to check that f is invertible modulo p (which should
	// almost always be the case in practice).
	//   t3 <- f (RNS+NTT)
	poly_mp_set_small(logn, t3, f, p)
	mp_NTT(logn, t3, gm, p, p0i)
	for i := 0; i < n; i++ {
		if t3[i] == 0 {
			return false
		}
	}

	// Layout:
	//   t1   F (unreduced, RNS+NTT)
	//   t2   g (RNS+NTT)
	//   t3   f (RNS+NTT)
	//   t4   free
	//   t5   free

    // We want to perform the reduction. Since this is the last one,
    // we want to be precise, i.e. to use the full expression for k:
	//
    //   k = round((F*adj(f) + G*adj(g))/(f*adj(f) + g*adj(g)))
	//
    // We do not have G but we know that G = (q + g*F)/f, which we
    // can compute modulo p (the division by f is exact over the
    // integers, hence computing it modulo p yields the correct result,
    // as long as the coefficients of G are in [-p/2,+p/2], which is
    // heuristically the case). We accumulate the numerator and
    // denominator into t2 and t3, respectively.
	for i := 0; i < hn; i++ {
		tf0 := t3[i]
		tf1 := t3[n - 1 - i]
		tg0 := t2[i]
		tg1 := t2[n - 1 - i]
		tF0 := t1[i]
		tF1 := t1[n - 1 - i]
		mf0 := mp_mmul(tf0, r2, p, p0i)
		mf1 := mp_mmul(tf1, r2, p, p0i)
		mg0 := mp_mmul(tg0, r2, p, p0i)
		mg1 := mp_mmul(tg1, r2, p, p0i)
		tG0 := mp_div(mp_add(q, mp_mmul(mg0, tF0, p, p0i), p), tf0, p)
		tG1 := mp_div(mp_add(q, mp_mmul(mg1, tF1, p, p0i), p), tf1, p)
		kn0 := mp_add(mp_mmul(mf1, tF0, p, p0i), mp_mmul(mg1, tG0, p, p0i), p)
		kn1 := mp_add(mp_mmul(mf0, tF1, p, p0i), mp_mmul(mg0, tG1, p, p0i), p)
		kd := mp_add(mp_mmul(mf0, tf1, p, p0i), mp_mmul(mg0, tg1, p, p0i), p)
		t2[i] = kn0
		t2[n - 1 - i] = kn1
		t3[i] = kd
		t3[n - 1 - i] = kd
	}

	// Layout:
	//   t1   F (unreduced, RNS+NTT)
	//   t2   F*adj(f) + G*adj(g) (RNS+NTT)
	//   t3   f*adj(f) + g*adj(g) (RNS+NTT)
	//   t4   free
	//   t5   free

	// Convert back numerator and denominator to plain integers.
	mp_mkigm(logn, t4, primes[0].ig, p, p0i)
	mp_iNTT(logn, t2, t4, p, p0i)
	mp_iNTT(logn, t3, t4, p, p0i)
	for i := 0; i < n; i++ {
		// NOTE: no truncature to 31 bits.
		t2[i] = uint32(mp_norm(t2[i], p))
		t3[i] = uint32(mp_norm(t3[i], p))
	}

	const downscale = 10
	// We need to divide t2 by t3, and round the result. We convert
	// them to FFT representation, downscaled by 2^10 (to avoid overflows).
	// We first convert f*adj(f) + g*adj(g), which is self-adjoint;
	// thus, its FFT representation only has half-size.
	rt4 := tmp_fxr[:n]
	for i := 0; i < n; i++ {
		x := uint64(int32(t3[i])) << (32 - downscale)
		rt4[i] = fxr_of_scaled32(x)
	}
	vect_FFT(logn, rt4)
	rt5 := tmp_fxr[:hn]
	rt3 := tmp_fxr[hn:]
	for i := 0; i < n; i++ {
		x := uint64(int32(t2[i])) << (32 - downscale)
		rt3[i] = fxr_of_scaled32(x)
	}
	vect_FFT(logn, rt3)

	// Layout:
	//   t1   F (unreduced, RNS+NTT)
	//   t2   free
	//   t3   free
	//   t4   free
	//   t5   free
	//   rt3  F*adj(f) + G*adj(g) (FFT)
	//   rt5  f*adj(f) + g*adj(g) (FFT) (half-size)

	// Divide F*adj(f) + G*adj(g) by f*adj(f) + g*adj(g), and round the
	// result into t2, with conversion to RNS.
	vect_div_selfadj_fft(logn, rt3, rt5)
	vect_iFFT(logn, rt3)
	for i := 0; i < n; i++ {
		t2[i] = mp_set(fxr_round(rt3[i]), p)
	}

	// Layout:
	//   t1   F (unreduced, RNS+NTT)
	//   t2   k (RNS)
	//   t3   free
	//   t4   free
	//   t5   free

	// Get back f and g, and convert all polynomials to RNS+NTT.
	gm = t5
	mp_mkgm(logn, gm, primes[0].g, p, p0i)
	poly_mp_set_small(logn, t3, f, p)
	poly_mp_set_small(logn, t4, g, p)
	mp_NTT(logn, t2, gm, p, p0i)
	mp_NTT(logn, t3, gm, p, p0i)
	mp_NTT(logn, t4, gm, p, p0i)

	// Layout:
	//   t1   F (unreduced, RNS+NTT)
	//   t2   k (RNS+NTT)
	//   t3   f (RNS+NTT)
	//   t4   g (RNS+NTT)
	//   t5   free

    // Reduce F by subtracting k*F, and recompute the corresponding G
    // with:
    //   G = (q + g*F)/f
    // (We did not keep the unreduced G, in order to save RAM.)
	for i := 0; i < n; i++ {
		tF := t1[i]
		tk := t2[i]
		tf := t3[i]
		tg := t4[i]
		mf := mp_mmul(tf, r2, p, p0i)
		mg := mp_mmul(tg, r2, p, p0i)
		tF = mp_sub(tF, mp_mmul(mf, tk, p, p0i), p)
		tG := mp_div(mp_add(q, mp_mmul(mg, tF, p, p0i), p), tf, p)
		t1[i] = tF
		t2[i] = tG
	}

	// Convert back F and G into normal representation.
	mp_mkigm(logn, t3, primes[0].ig, p, p0i)
	mp_iNTT(logn, t1, t3, p, p0i)
	mp_iNTT(logn, t2, t3, p, p0i)
	poly_mp_norm(logn, t1, p)
	poly_mp_norm(logn, t2, p)

	// By construction, f*G - g*F = q modulo p; if both F and G
	// are in the correct range ([-127,+127]), then this equation
	// will also hold over plain integers:
	//   N_inf(f*G - g*F) <= (127^2)*n*2 < 2^25 < p/2
	// Verifying that F and G are in range is done by the caller.
	return true
}

// Solve the NTRU equation for the provided (f,g). The (F,G) solution,
// if found, is written into the provided arrays.
// Returned value is true on success, false on error.
//
// tmp[] must have room for 6*n words. tmp_fxr[] must have room for 2.5*n
// elements.
func solve_NTRU(logn uint,
	f []int8, g []int8, F []int8, G []int8, tmp []uint32, tmp_fxr []fxr) bool {

	n := 1 << logn

	if !solve_NTRU_deepest(logn, f, g, tmp) {
		return false
	}
	for depth := logn - 1; depth > 0; depth-- {
		if !solve_NTRU_intermediate(logn, f, g, depth, tmp, tmp_fxr) {
			return false
		}
	}
	if !solve_NTRU_depth0(logn, f, g, tmp, tmp_fxr) {
		return false
	}

	// F and G are at the start of tmp[] (plain, 31 bits per value).
	// We need to convert them to 8-bit representation, and check
	// that they are within the expected range.
	lim := int32(127)
	if !poly_big_to_small(logn, F, tmp, lim) {
		return false
	}
	if !poly_big_to_small(logn, G, tmp[n:], lim) {
		return false
	}
	return true
}

// Check that a given (f,g) has an acceptable orthogonolized norm.
// tmp_fxr[] must have room for 2.5*n fxr values.
func check_ortho_norm(logn uint, f []int8, g []int8, tmp_fxr []fxr) bool {
	n := 1 << logn
	rt1 := tmp_fxr[:n]
	rt2 := tmp_fxr[n : 2*n]
	rt3 := tmp_fxr[2*n:]
	vect_set(logn, rt1, f)
	vect_set(logn, rt2, g)
	vect_FFT(logn, rt1)
	vect_FFT(logn, rt2)
	vect_invnorm_fft(logn, rt3, rt1, rt2, 0)
	vect_adj_fft(logn, rt1)
	vect_adj_fft(logn, rt2)
	vect_mul_realconst(logn, rt1, fxr_of(12289))
	vect_mul_realconst(logn, rt2, fxr_of(12289))
	vect_mul_selfadj_fft(logn, rt1, rt3)
	vect_mul_selfadj_fft(logn, rt2, rt3)
	vect_iFFT(logn, rt1)
	vect_iFFT(logn, rt2)
	sn := fxr_ZERO
	for i := 0; i < n; i++ {
		sn = fxr_add(sn, fxr_add(fxr_sqr(rt1[i]), fxr_sqr(rt2[i])))
	}
    // Constant is (0.999*1.17*sqrt(q))^2, scaled up by 2^32 for the
    // fixed-point representation.
	return fxr_lt(sn, fxr_of_scaled32(72107278641426))
}
