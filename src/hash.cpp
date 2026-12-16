#include "hash.hpp"
namespace hypericum
{
    namespace
    {
        Streebog prefix(const Digest256 &seed, const Address &adrs)
        {
            Streebog h;
            h.update(seed);
            h.update(Digest256{});
            h.update(adrs.bytes());
            return h;
        }
    }
    Digest256 f(const Digest256 &seed, const Address &adrs, const Digest256 &message)
    {
        auto h = prefix(seed, adrs);
        h.update(message);
        return h.digest256();
    }
    Digest256 thl(const Digest256 &seed, const Address &adrs, const WotsElements &message)
    {
        auto h = prefix(seed, adrs);
        for (const auto &element : message)
            h.update(element);
        return h.digest256();
    }
    Digest256 prf(const Digest256 &secret, const Digest256 &seed, const Address &adrs)
    {
        Streebog h;
        h.update(secret);
        h.update(Digest256{});
        h.update(seed);
        h.update(adrs.bytes());
        return h.digest256();
    }
    Digest256 h_select(const Digest256 &seed, const Address &adrs, const std::array<Byte, 4> &salt, const Digest256 &message)
    {
        auto h = prefix(seed, adrs);
        h.update(salt);
        h.update(message);
        return h.digest256();
    }
    Digest256 h_node(const Digest256 &seed, const Address &adrs, const Digest256 &left, const Digest256 &right)
    {
        auto h = prefix(seed, adrs);
        h.update(left);
        h.update(right);
        return h.digest256();
    }
    Digest256 thk(const Digest256 &seed, const Address &adrs, const std::array<Digest256, 37> &roots)
    {
        auto h = prefix(seed, adrs);
        for (const auto &root : roots)
            h.update(root);
        return h.digest256();
    }
    Digest256 prf_msg(const Digest256 &secret_prf, const Digest256 &seed, std::span<const Byte> message)
    {
        constexpr Digest256 opt = {0x54, 0x75, 0x72, 0x63, 0x68, 0x65, 0x6e, 0x6b,
                                   0x6f, 0x7c, 0x4b, 0x55, 0x44, 0x49, 0x4e, 0x4f, 0x56, 0x7c, 0x47, 0x72,
                                   0x65, 0x62, 0x6e, 0x65, 0x76, 0x7c, 0x51, 0x41, 0x50, 0x50, 0x0d, 0x0a};
        Streebog h;
        h.update(secret_prf);
        h.update(Digest256{});
        h.update(seed);
        h.update(opt);
        h.update(message);
        return h.digest256();
    }
    Digest512 h_msg(const Digest256 &randomizer, const Digest256 &seed, const Digest256 &root, const std::array<Byte, 4> &salt, std::span<const Byte> message)
    {
        Streebog h(Streebog::Size::bits512);
        h.update(randomizer);
        h.update(Digest256{});
        h.update(seed);
        h.update(root);
        h.update(salt);
        h.update(message);
        return h.digest();
    }

}
