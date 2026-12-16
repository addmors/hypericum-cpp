#include "adrs.hpp"
#include <algorithm>
namespace hypericum
{
    std::array<Byte, 4> big_endian(std::uint32_t v)
    {
        return {static_cast<Byte>(v >> 24), static_cast<Byte>(v >> 16), static_cast<Byte>(v >> 8), static_cast<Byte>(v)};
    }
    void Address::set_type(AddressType value)
    {
        type = value;
        if (type == AddressType::tree) keypair = 0;
    }

    void Address::set_suffix(std::uint64_t v)
    {
        const bool tree_suffix = type == AddressType::tree || type == AddressType::fors_tree || type == AddressType::keygen_fors;
        if (type == AddressType::wots_hash || type == AddressType::keygen_wots || tree_suffix)
            chain = static_cast<std::uint32_t>(v >> 32);
        if (type == AddressType::wots_hash || tree_suffix)
            step = static_cast<std::uint32_t>(v);
    }
    std::array<Byte, 28> Address::bytes() const
    {
        std::array<Byte, 28> out{};
        auto put = [&](std::size_t offset, std::uint32_t v)
        {
            auto b = big_endian(v);
            std::copy(b.begin(), b.end(), out.begin() + offset);
        };
        put(0, layer);
        put(4, static_cast<std::uint32_t>(tree >> 32));
        put(8, static_cast<std::uint32_t>(tree));
        put(12, static_cast<std::uint32_t>(type));
        put(16, keypair);
        const bool tree_suffix = type == AddressType::tree || type == AddressType::fors_tree || type == AddressType::keygen_fors;
        if (type == AddressType::wots_hash || type == AddressType::keygen_wots || tree_suffix)
            put(20, chain);
        if (type == AddressType::wots_hash || tree_suffix)
            put(24, step);
        return out;
    }
}
