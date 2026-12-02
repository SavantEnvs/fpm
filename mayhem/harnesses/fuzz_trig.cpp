// libFuzzer harness for fpm's trigonometry (include/fpm/math.hpp):
//   sin, cos, tan, atan, asin, acos, atan2
// over fuzzer-chosen raw fixed-point values (fixed::from_raw_value), for several formats.
// cos() is where upstream fixed a signed overflow (22bab8ff3a: cos(x) = sin(x + pi/2) overflowed
// the base integer for large x); UBSan (halting) turns such an overflow into a crash.
//
// Input layout: byte 0 selects the fixed-point format, then 4-byte little-endian raw values,
// taken in (x, y) pairs.
#include <fpm/fixed.hpp>
#include <fpm/math.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

template <typename Fixed>
Fixed raw(const uint8_t* p) {
    using B = decltype(Fixed{}.raw_value());
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(B) <= 8 ? sizeof(B) : 8);
    return Fixed::from_raw_value(static_cast<B>(v));
}

template <typename Fixed>
void run(const uint8_t* data, size_t size) {
    using B = decltype(Fixed{}.raw_value());
    constexpr size_t W = sizeof(B);
    volatile B sink = 0;
    for (size_t off = 0; off + 2 * W <= size; off += 2 * W) {
        const Fixed x = raw<Fixed>(data + off);
        const Fixed y = raw<Fixed>(data + off + W);

        sink = sink ^ fpm::sin(x).raw_value();
        const Fixed c = fpm::cos(x);
        sink = sink ^ c.raw_value();
        // tan(): asserts abs(cos(x)).raw_value() > 1 (no representable infinity, math.hpp).
        if (fpm::abs(c).raw_value() > 1) sink = sink ^ fpm::tan(x).raw_value();
        sink = sink ^ fpm::atan(x).raw_value();
        // asin()/acos(): domain is [-1, +1] (asserted in math.hpp).
        if (x >= Fixed(-1) && x <= Fixed(1)) {
            sink = sink ^ fpm::asin(x).raw_value();
            sink = sink ^ fpm::acos(x).raw_value();
        }
        // atan2(): asserts y != 0 when x == 0 (math.hpp).
        if (x != Fixed(0) || y != Fixed(0)) sink = sink ^ fpm::atan2(y, x).raw_value();
    }
    (void)sink;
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
