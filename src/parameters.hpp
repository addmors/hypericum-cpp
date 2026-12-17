#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace hypericum
{
    enum class Mode { b_128_20, b_256_20, b_256_64, m_128_20, m_256_20, m_256_64 };

    struct Parameters
    {
        std::string_view name;
        unsigned height, layers, fors_height, fors_trees;
        constexpr unsigned xmss_height() const { return height / layers; }
        constexpr unsigned tree_bits() const { return height - xmss_height(); }
        constexpr std::size_t digest_bytes() const { return ((fors_trees + 1) * fors_height + 7) / 8; }
        constexpr std::size_t xmss_bytes() const { return 2052 + 32 * xmss_height(); }
        constexpr std::size_t fors_bytes() const { return 32 * (fors_height + 1) * fors_trees; }
        constexpr std::size_t signature_bytes() const { return 36 + fors_bytes() + layers * xmss_bytes(); }
    };

    template<Mode> inline constexpr Parameters parameters{};
    template<> inline constexpr Parameters parameters<Mode::b_128_20>{"b_128_20", 20, 5, 9, 17};
    template<> inline constexpr Parameters parameters<Mode::b_256_20>{"b_256_20", 21, 7, 10, 35};
    template<> inline constexpr Parameters parameters<Mode::b_256_64>{"b_256_64", 66, 22, 9, 37};
    template<> inline constexpr Parameters parameters<Mode::m_128_20>{"m_128_20", 20, 2, 11, 13};
    template<> inline constexpr Parameters parameters<Mode::m_256_20>{"m_256_20", 26, 2, 18, 14};
    template<> inline constexpr Parameters parameters<Mode::m_256_64>{"m_256_64", 68, 4, 18, 14};
}