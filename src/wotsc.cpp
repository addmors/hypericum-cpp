#include "wotsc.hpp"
#include <algorithm>
#include <numeric>
#include <stdexcept>
namespace hypericum
{
    namespace
    {
        bool balanced(const std::array<Byte, 64> &digits)
        {
            return std::accumulate(digits.begin(), digits.end(), 0u) == 480;
        }
    }
    std::array<Byte, wots_signature_bytes> WotsSignature::bytes() const
    {
        std::array<Byte, wots_signature_bytes> out{};
        for (std::size_t i = 0; i < 64; ++i)
            std::copy(elements[i].begin(), elements[i].end(), out.begin() + 32 * i);
        std::copy(salt.begin(), salt.end(), out.begin() + 2048);
        return out;
    }
    std::optional<WotsSignature> WotsSignature::parse(std::span<const Byte> input)
    {
        if (input.size() != wots_signature_bytes)
            return std::nullopt;
        WotsSignature out;
        for (std::size_t i = 0; i < 64; ++i)
            std::copy_n(input.begin() + 32 * i, 32, out.elements[i].begin());
        std::copy_n(input.begin() + 2048, 4, out.salt.begin());
        return out;
    }
    std::array<Byte, 64> unpack_nibbles(const Digest256 &digest)
    {
        std::array<Byte, 64> out{};
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[2 * i] = digest[i] >> 4;
            out[2 * i + 1] = digest[i] & 15;
        }
        return out;
    }
    Digest256 chain(const Digest256 &seed, Digest256 value, std::uint32_t index, unsigned start, unsigned steps, Address address)
    {
        if (index >= 64 || start > 15 || steps > 15 - start)
            throw std::invalid_argument("invalid WOTS chain range");
        Address adrs = address;
        adrs.set_type(AddressType::wots_hash);
        adrs.chain = index;
        adrs.step = 0;
        for (unsigned i = start; i < start + steps; ++i)
        {
            adrs.step = i;
            value = f(seed, adrs, value);
        }
        return value;
    }
    WotsElements wots_secret_key(const Digest256 &secret, const Digest256 &seed, Address address)
    {
        WotsElements out{};
        Address adrs = address;
        adrs.set_type(AddressType::keygen_wots);
        adrs.set_suffix(0);
        for (std::uint32_t i = 0; i < 64; ++i)
        {
            adrs.chain = i;
            out[i] = prf(secret, seed, adrs);
        }
        return out;
    }
    Digest256 wots_public_key(const Digest256 &secret, const Digest256 &seed, Address address)
    {
        auto elements = wots_secret_key(secret, seed, address);
        for (std::uint32_t i = 0; i < 64; ++i)
            elements[i] = chain(seed, elements[i], i, 0, 15, address);
        address.set_type(AddressType::wots_pk);
        return thl(seed, address, elements);
    }
    std::optional<WotsSignature> wots_sign(const Digest256 &message, const Digest256 &secret, const Digest256 &seed, std::uint32_t max_iterations, Address address)
    {
        if (max_iterations > wots_max_iterations)
            throw std::invalid_argument("salt search limit exceeds parameter set");
        address.set_type(AddressType::sign_msg);
        WotsSignature sig;
        std::array<Byte, 64> digits{};
        bool found = false;
        for (std::uint32_t i = 0; i < max_iterations; ++i)
        {
            sig.salt = big_endian(i);
            digits = unpack_nibbles(h_select(seed, address, sig.salt, message));
            if (balanced(digits))
            {
                found = true;
                break;
            }
        }
        if (!found)
            return std::nullopt;
        sig.elements = wots_secret_key(secret, seed, address);
        for (std::uint32_t i = 0; i < 64; ++i)
            sig.elements[i] = chain(seed, sig.elements[i], i, 0, digits[i], address);
        return sig;
    }
    std::optional<Digest256> wots_pk_from_sig(const Digest256 &message, const WotsSignature &sig, const Digest256 &seed, Address address)
    {
        address.set_type(AddressType::sign_msg);
        auto digits = unpack_nibbles(h_select(seed, address, sig.salt, message));
        if (!balanced(digits))
            return std::nullopt;
        WotsElements elements{};
        for (std::uint32_t i = 0; i < 64; ++i)
            elements[i] = chain(seed, sig.elements[i], i, digits[i], 15 - digits[i], address);
        address.set_type(AddressType::wots_pk);
        return thl(seed, address, elements);
    }
    bool wots_verify(const Digest256 &message, const WotsSignature &sig, const Digest256 &seed, const Digest256 &public_key)
    {
        auto recovered = wots_pk_from_sig(message, sig, seed);
        if (!recovered)
            return false;
        unsigned difference = 0;
        for (std::size_t i = 0; i < 32; ++i)
            difference |= (*recovered)[i] ^ public_key[i];
        return difference == 0;
    }
}
