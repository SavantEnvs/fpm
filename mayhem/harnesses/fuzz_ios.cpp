// libFuzzer harness for fpm's text I/O (include/fpm/ios.hpp):
//   operator>>(std::istream&, fpm::fixed&)  -- the decimal/hex/exponent/inf/nan parser
//   operator<<(std::ostream&, fpm::fixed)   -- the formatter (fixed/scientific/hexfloat/general,
//                                              precision, width, showpos/showpoint/uppercase,
//                                              adjustfield, locale thousands grouping)
//
// Input layout: byte 0 = format flags, byte 1 = precision, byte 2 = width/locale,
// the rest = text fed to the parser. Every value parsed is printed back under the chosen
// format, and the printed text is parsed again (a round trip through both directions).
#include <fpm/fixed.hpp>
#include <fpm/math.hpp>
#include <fpm/ios.hpp>

#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <locale>
#include <sstream>
#include <string>

namespace {

// A numpunct with thousands grouping and non-default separators, so the formatter's grouping
// path and the parser's thousands-separator path are reachable. Built once, never modified.
struct grouping_punct : std::numpunct<char> {
    char do_decimal_point() const override { return ','; }
    char do_thousands_sep() const override { return '.'; }
    std::string do_grouping() const override { return "\1\2\3"; }
};

const std::locale& grouped_locale() {
    static const std::locale loc(std::locale::classic(), new grouping_punct);
    return loc;
}

void apply_format(std::ios_base& s, uint8_t flags, uint8_t prec, uint8_t width) {
    std::ios_base::fmtflags f{};
    switch (flags & 3) {
        case 0: break;
        case 1: f |= std::ios_base::fixed; break;
        case 2: f |= std::ios_base::scientific; break;
        case 3: f |= std::ios_base::fixed | std::ios_base::scientific; break;  // hexfloat
    }
    if (flags & 4) f |= std::ios_base::showpoint;
    if (flags & 8) f |= std::ios_base::showpos;
    if (flags & 16) f |= std::ios_base::uppercase;
    switch ((flags >> 5) & 3) {
        case 0: break;
        case 1: f |= std::ios_base::left; break;
        case 2: f |= std::ios_base::right; break;
        case 3: f |= std::ios_base::internal; break;
    }
    s.flags(f);
    // Negative precision is handled by the formatter ("reset to the default").
    s.precision((prec & 0x80) ? -1 : (prec & 0x3f));
    s.width(width & 0x3f);
}

template <typename Fixed>
void round_trip(const std::string& text, uint8_t flags, uint8_t prec, uint8_t width) {
    const bool grouped = (width & 0x40) != 0;
    std::istringstream is(text);
    if (grouped) is.imbue(grouped_locale());
    Fixed x;
    for (int n = 0; n < 64 && (is >> x); ++n) {
        std::ostringstream os;
        if (grouped) os.imbue(grouped_locale());
        apply_format(os, flags, prec, width);
        os << x;

        std::istringstream again(os.str());
        if (grouped) again.imbue(grouped_locale());
        Fixed y;
        again >> y;
        (void)y;
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3) return -1;
    const uint8_t flags = data[0], prec = data[1], width = data[2];
    const std::string text(reinterpret_cast<const char*>(data + 3), size - 3);

    round_trip<fpm::fixed_16_16>(text, flags, prec, width);
    round_trip<fpm::fixed_24_8>(text, flags, prec, width);
    round_trip<fpm::fixed_8_24>(text, flags, prec, width);
    round_trip<fpm::fixed<std::int16_t, std::int32_t, 8>>(text, flags, prec, width);
    return 0;
}
