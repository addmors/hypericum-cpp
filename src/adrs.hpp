#pragma once
#include "streebog/streebog.hpp"
namespace hypericum
{
    enum class AddressType : std::uint32_t
    {
        wots_hash = 0,
        wots_pk = 1,
        tree = 2,
        fors_tree = 3,
        fors_roots = 4,
        sign_msg = 5,
        keygen_wots = 6,
        keygen_fors = 7
    };
    struct Address
    {
        AddressType type = AddressType::wots_hash;
        // Suffix: chain/step for WOTS, height/index for trees.
        std::uint32_t chain = 0, step = 0;
        std::uint32_t layer = 0;
        std::uint64_t tree = 0;
        std::uint32_t keypair = 0;
        void set_type(AddressType value);
        void set_suffix(std::uint64_t value);
        std::array<Byte, 28> bytes() const;
    };
    std::array<Byte, 4> big_endian(std::uint32_t value);
}
