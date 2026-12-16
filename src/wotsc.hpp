#pragma once
#include "hash.hpp"
#include <optional>
namespace hypericum
{
    inline constexpr std::uint32_t wots_max_iterations = 186731;
    inline constexpr std::size_t wots_signature_bytes = 2052;
    struct WotsSignature
    {
        WotsElements elements{};
        std::array<Byte, 4> salt{};
        std::array<Byte, wots_signature_bytes> bytes() const;
        static std::optional<WotsSignature> parse(std::span<const Byte> bytes);
    };
    std::array<Byte, 64> unpack_nibbles(const Digest256 &digest);
    Digest256 chain(const Digest256 &seed, Digest256 value, std::uint32_t index, unsigned start, unsigned steps, Address address = {});
    WotsElements wots_secret_key(const Digest256 &secret, const Digest256 &seed, Address address = {});
    Digest256 wots_public_key(const Digest256 &secret, const Digest256 &seed, Address address = {});
    // A WOTS key MUST sign only one message. Do not reuse a seed/address identity for different messages.
    std::optional<WotsSignature> wots_sign(const Digest256 &message, const Digest256 &secret, const Digest256 &seed, std::uint32_t max_iterations = wots_max_iterations, Address address = {});
    std::optional<Digest256> wots_pk_from_sig(const Digest256 &message, const WotsSignature &sig, const Digest256 &seed, Address address = {});
    bool wots_verify(const Digest256 &message, const WotsSignature &sig, const Digest256 &seed, const Digest256 &public_key);
}
