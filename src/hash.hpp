#pragma once
#include "adrs.hpp"
namespace hypericum
{
    using WotsElements = std::array<Digest256, 64>;
    Digest256 f(const Digest256 &seed, const Address &adrs, const Digest256 &message);
    Digest256 thl(const Digest256 &seed, const Address &adrs, const WotsElements &message);
    Digest256 prf(const Digest256 &secret, const Digest256 &seed, const Address &adrs);
    Digest256 h_select(const Digest256 &seed, const Address &adrs, const std::array<Byte, 4> &salt, const Digest256 &message);
    Digest256 h_node(const Digest256 &seed, const Address &adrs, const Digest256 &left, const Digest256 &right);
    Digest256 thk(const Digest256 &seed, const Address &adrs, const std::array<Digest256,37> &roots);
    Digest256 prf_msg(const Digest256 &secret_prf, const Digest256 &seed, std::span<const Byte> message);
    Digest512 h_msg(const Digest256 &randomizer, const Digest256 &seed, const Digest256 &root, const std::array<Byte,4> &salt, std::span<const Byte> message);

}
