// libFuzzer harness for fpm's arithmetic, conversions and non-trig math
// (include/fpm/fixed.hpp, include/fpm/math.hpp) over fuzzer-chosen raw fixed-point values.
//
// Input layout: byte 0 selects the fixed-point format, then records of
// [op byte][x raw][y raw] (raw = sizeof(base type) little-endian bytes).
//
// Inputs are skipped only where they break a precondition of fpm's contract:
//  - an assert in the library (division/fmod by zero, sqrt of a negative, log of a non-positive,
//    the pow domain); each skip cites its assert;
//  - the caller's duty to keep results representable: docs/index.md:119 ("like integers, you must
//    ensure that they do not overflow or underflow"; also docs/index.md:77). Each such skip is
//    marked [no-overflow] and checks the exact result (in int64 or double) against the format's
//    range BEFORE the call, never whether the call crashes.
// Library-internal overflow on an input whose result IS representable (cbrt/floor/fmod of the
// most-negative value, the int16 from_custom_fraction<1000000> intermediate) is not filtered.
#include <fpm/fixed.hpp>
#include <fpm/math.hpp>

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <type_traits>

namespace {

volatile int64_t g_sink;
template <typename Fixed>
void use(Fixed v) { g_sink = g_sink ^ static_cast<int64_t>(v.raw_value()); }

template <typename Fixed>
Fixed raw(const uint8_t* p) {
    using B = decltype(Fixed{}.raw_value());
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(B));
    return Fixed::from_raw_value(static_cast<B>(v));
}

// The representable range of a format, for the [no-overflow] checks (docs/index.md:119).
template <typename Fixed>
struct Range {
    using B = decltype(Fixed{}.raw_value());
    static constexpr int64_t rmin = std::numeric_limits<B>::min();
    static constexpr int64_t rmax = std::numeric_limits<B>::max();
    static double ulp() { return static_cast<double>(Fixed::from_raw_value(1)); }
    static double lo() { return static_cast<double>(Fixed::from_raw_value(static_cast<B>(rmin))); }
    static double hi() { return static_cast<double>(Fixed::from_raw_value(static_cast<B>(rmax))); }
    static bool raw_fits(int64_t r) { return r >= rmin && r <= rmax; }
    // Exact result v fits (with `margin` to spare for the library's LSB rounding).
    static bool fits(double v, double margin) {
        return std::isfinite(v) && v >= lo() + margin && v <= hi() - margin;
    }
    static bool fits(double v) { return fits(v, ulp()); }
    // For the approximated exp/exp2/pow: keep the magnitude within half the range.
    static bool fits_approx(double mag) { return std::isfinite(mag) && mag <= hi() / 2; }
    // A value the library later divides by must not underflow to 0 (operator/=: assert(y != 0)).
    static bool nonzero_approx(double mag) { return mag >= 4 * ulp(); }
    static int frac_bits() { int f = 0; for (double u = ulp(); u < 1; u *= 2) ++f; return f; }
};

// pow(fixed, int): for a negative exponent every squared intermediate |x|^(2^k) is (or precedes)
// a divisor, so each must stay non-zero and in range; the result must fit too.
template <typename Fixed>
bool pow_int_ok(double ax, long long e) {
    using R = Range<Fixed>;
    if (e >= 0) return R::fits_approx(std::pow(ax, static_cast<double>(e)));  // [no-overflow]
    double v = ax;
    for (unsigned long long m = static_cast<unsigned long long>(-e); m != 0; m /= 2, v = v * v) {
        if (!R::nonzero_approx(v) || !R::fits_approx(v)) return false;  // [no-overflow] (underflow)
    }
    return R::fits_approx(std::pow(ax, static_cast<double>(e)));        // [no-overflow]
}

// Fixed-to-fixed conversion: from_fixed_point<F_src> multiplies the source raw value by
// 2^(F_dst - F_src) in the source base type when F_dst > F_src; that product must fit
// (fixed.hpp:102). Dropping high bits of the *result* is documented (docs/index.md:79), not filtered.
template <typename Dst, typename Src>
void convert(Src x) {
    const int fs = Range<Src>::frac_bits(), fd = Range<Dst>::frac_bits();
    if (fd > fs && !Range<Src>::raw_fits(static_cast<int64_t>(x.raw_value()) * (int64_t(1) << (fd - fs)))) return;  // [no-overflow]
    use(Dst(x));
}

template <typename Fixed>
void op(uint8_t code, Fixed x, Fixed y) {
    using B = decltype(Fixed{}.raw_value());
    using R = Range<Fixed>;
    const Fixed zero(0);
    const double dx = static_cast<double>(x), dy = static_cast<double>(y);
    const int64_t rx = x.raw_value(), ry = y.raw_value();
    // exp(v) / exp2(v) for v < 0 computes 1 / exp(-v): |result| at |v| must fit (docs/index.md:119).
    auto exp_ok = [](double v) { return R::fits_approx(std::exp(std::fabs(v))); };
    auto exp2_ok = [](double v) { return R::fits_approx(std::exp2(std::fabs(v))); };
    switch (code % 26) {
        case 0: if (R::raw_fits(rx + ry)) use(x + y); break;    // [no-overflow]
        case 1: if (R::raw_fits(rx - ry)) use(x - y); break;    // [no-overflow]
        case 2: if (R::fits(dx * dy)) use(x * y); break;        // [no-overflow]
        case 3:
            if (y == zero) break;                               // operator/=: assert(y != 0)
            if (R::fits(dx / dy)) use(x / y);                   // [no-overflow]
            break;
        case 4: if (y != zero) use(fpm::fmod(x, y)); break;     // fmod: assert(y != 0)
        case 5:
            if (y == zero) break;                               // remainder: assert(y != 0)
            if (R::fits(dx / dy, 1.0)) use(fpm::remainder(x, y));  // [no-overflow] nearbyint(x / y)
            break;
        case 6: if (y != zero) { int q; use(fpm::remquo(x, y, &q)); g_sink = g_sink ^ q; } break;
        case 7: if (x >= zero) use(fpm::sqrt(x)); break;        // sqrt: assert(x >= 0)
        case 8: use(fpm::cbrt(x)); break;
        case 9: if (exp_ok(dx)) use(fpm::exp(x)); break;        // [no-overflow]
        case 10: if (exp2_ok(dx)) use(fpm::exp2(x)); break;     // [no-overflow]
        case 11: if (exp_ok(dx)) use(fpm::expm1(x)); break;     // [no-overflow]
        case 12: if (x > zero) use(fpm::log(x)); break;         // log2: assert(x > 0)
        case 13: if (x > zero) use(fpm::log2(x)); break;
        case 14: if (x > zero) use(fpm::log10(x)); break;
        case 15:
            // log(1 + x): 1 + x > 0 (log2's assert) and 1 + x must fit [no-overflow].
            if (x > Fixed(-1) && R::fits(dx + 1, 0)) use(fpm::log1p(x));
            break;
        case 16: {
            // pow(fixed, fixed): base == 0 needs exp > 0 (assert); a fractional exp needs base > 0.
            if (x == zero) { if (y > zero) use(fpm::pow(x, y)); break; }
            const bool integral = fpm::trunc(y) == y;
            if (!integral && !(x > zero)) break;
            // The library computes inner = pow(x, |y|) and, for y < 0, returns 1 / inner, so inner
            // must fit and (for y < 0) not underflow to 0 [no-overflow].
            double inner;
            if (integral) {
                inner = std::pow(std::fabs(dx), std::fabs(dy));
            } else {
                // Fractional: inner = exp2(log2(x) * |y|), with fpm's own log2 as the argument.
                const double t = static_cast<double>(fpm::log2(x)) * std::fabs(dy);
                if (!R::fits(t) || !exp2_ok(t)) break;          // [no-overflow] exp2's argument
                inner = std::exp2(t);
            }
            if (!R::fits_approx(inner)) break;                  // [no-overflow]
            if (y < zero && (!R::nonzero_approx(inner) || !R::fits_approx(1 / inner))) break;
            use(fpm::pow(x, y));
            break;
        }
        case 17: {
            // pow(fixed, int): base == 0 needs exp > 0 (assert).
            const int e = static_cast<int>(ry % 64);
            if (x == zero && !(e > 0)) break;
            if (x != zero && !pow_int_ok<Fixed>(std::fabs(dx), e)) break;  // [no-overflow]
            use(fpm::pow(x, e));
            break;
        }
        case 18: {
            // Same raw values without LSB rounding (EnableRounding = false): the other branch of
            // operator*=, operator/= and from_fixed_point. (fpm::hypot is not callable: with asserts
            // on, its `assert(x != 0 || y != 0)` does not compile, there is no fixed == int.)
            using NI = typename std::conditional<sizeof(B) == 2, std::int32_t, std::int64_t>::type;
            using NR = fpm::fixed<B, NI, sizeof(B) * 4, false>;
            using RN = Range<NR>;
            const NR a = NR::from_raw_value(x.raw_value()), b = NR::from_raw_value(y.raw_value());
            const double da = static_cast<double>(a), db = static_cast<double>(b);
            if (RN::fits(da * db)) use(a * b);                             // [no-overflow]
            if (b != NR(0) && RN::fits(da / db)) use(a / b);  // operator/=: assert(y != 0); [no-overflow]
            use(NR::template from_fixed_point<sizeof(B) * 8 - 2>(rx));    // a right shift: always fits
            break;
        }
        case 19: { Fixed ip; use(fpm::modf(x, &ip)); use(ip); break; }
        case 20:
            use(fpm::floor(x)); use(fpm::trunc(x));
            // ceil/round/nearbyint/rint/abs of values whose result exceeds the range [no-overflow].
            if (std::ceil(dx) <= R::hi()) use(fpm::ceil(x));
            if (std::round(dx) <= R::hi()) {
                use(fpm::round(x)); use(fpm::nearbyint(x)); use(fpm::rint(x));
            }
            if (rx != R::rmin) use(fpm::abs(x));
            break;
        case 21: {
            // Conversions between fixed formats and to/from floating point / integers.
            convert<fpm::fixed_16_16>(x); convert<fpm::fixed_24_8>(x); convert<fpm::fixed_8_24>(x);
            convert<fpm::fixed<std::int16_t, std::int32_t, 8>>(x);
            use(Fixed(dx));
            // float(y) can round past the range; the double -> B cast must fit [no-overflow].
            const double fy = static_cast<double>(static_cast<float>(y)) / R::ulp();
            if (fy + 0.5 < static_cast<double>(R::rmax) + 1 && fy - 0.5 > static_cast<double>(R::rmin) - 1)
                use(Fixed(static_cast<float>(y)));
            g_sink = g_sink ^ static_cast<int64_t>(static_cast<int>(x));
            break;
        }
        case 22: {
            // from_fixed_point<4>: raw * 2^(F - 4) must fit [no-overflow].
            if (R::raw_fits(rx * (int64_t(1) << (R::frac_bits() - 4))))
                use(Fixed::template from_fixed_point<4>(rx));
            use(Fixed::template from_fixed_point<sizeof(B) * 8 - 2>(rx));  // a right shift: always fits
            // from_custom_fraction<N>(i, f) is i + f / N, which must fit [no-overflow].
            const int64_t i6 = rx % 100000, f6 = ry % 1000000;
            if (R::fits(static_cast<double>(i6) + static_cast<double>(f6) / 1e6, 1.0))
                use(Fixed::template from_custom_fraction<1000000ull>(i6, f6));
            const int i3 = static_cast<int>(rx % 1000), f3 = static_cast<int>(ry % 3);
            if (R::fits(i3 + f3 / 3.0, 1.0))
                use(Fixed::template from_custom_fraction<3ull>(i3, f3));
            break;
        }
        case 23:
            g_sink = g_sink ^ fpm::fpclassify(x) ^ fpm::signbit(x) ^ fpm::isless(x, y) ^ (x == y) ^ (x < y);
            use(fpm::nextafter(x, y)); use(fpm::nexttoward(x, y));
            if (rx != R::rmin) use(fpm::copysign(x, y));        // [no-overflow] |min| does not fit
            break;
        case 24: {
            const int n = static_cast<int>(ry % 1000);
            if (R::fits(dx + n, 0)) { Fixed a = x; a += n; use(a); }       // [no-overflow]
            if (R::raw_fits(rx * n)) { Fixed b = x; b *= n; use(b); }      // [no-overflow]
            // operator/=(int): assert(y != 0); min / -1 does not fit [no-overflow].
            if (n != 0 && R::raw_fits(rx / n)) { Fixed c = x; c /= n; use(c); }
            break;
        }
        case 25: {
            // A short chained computation (as numeric code does): sqrt(x*x + y*y), exp(fmod(x, 8)).
            if (R::fits(dx * dx) && R::fits(dy * dy) && R::fits(dx * dx + dy * dy, 4 * R::ulp())) {  // [no-overflow]
                use(fpm::sqrt(x * x + y * y));
            }
            if (Fixed(8) > zero) {  // 8 fits this format
                const Fixed m = fpm::fmod(x, Fixed(8));
                if (exp_ok(static_cast<double>(m))) use(fpm::exp(m));  // [no-overflow]
            }
            break;
        }
    }
}

template <typename Fixed>
void run(const uint8_t* data, size_t size) {
    using B = decltype(Fixed{}.raw_value());
    constexpr size_t REC = 1 + 2 * sizeof(B);
    for (size_t off = 0; off + REC <= size; off += REC) {
        op<Fixed>(data[off], raw<Fixed>(data + off + 1), raw<Fixed>(data + off + 1 + sizeof(B)));
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) return -1;
    const uint8_t sel = data[0];
    ++data;
    --size;
    switch (sel % 4) {
        case 0: run<fpm::fixed_16_16>(data, size); break;
        case 1: run<fpm::fixed_24_8>(data, size); break;
        case 2: run<fpm::fixed_8_24>(data, size); break;
        case 3: run<fpm::fixed<std::int16_t, std::int32_t, 12>>(data, size); break;
    }
    return 0;
}
