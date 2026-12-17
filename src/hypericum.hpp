#pragma once
#include "trees.hpp"
#include <vector>
namespace hypericum
{
    inline constexpr std::size_t public_key_bytes = 64, secret_key_bytes = 128;
    inline constexpr std::size_t signature_bytes = 32 + 4 + fors_signature_bytes + hypertree_signature_bytes;
    inline constexpr std::uint32_t sign_max_iterations = 23258071;
    using PublicKey = std::array<Byte, public_key_bytes>;
    using SecretKey = std::array<Byte, secret_key_bytes>;
    using Signature = std::array<Byte, signature_bytes>;
    struct KeyPair
    {
        PublicKey public_key{};
        SecretKey secret_key{};
    };
    // Each seed must contain 32 bytes of independent cryptographic entropy.
    KeyPair generate_keypair(const Digest256 &secret_seed, const Digest256 &secret_prf, const Digest256 &public_seed);
    // Uses the OS cryptographic RNG, throws on entropy failure.
    KeyPair generate_keypair();
    // Deterministic reference-compatible detached signature. nullopt on search failure.
    std::optional<Signature> sign(std::span<const Byte> message, std::span<const Byte> secret_key, std::uint32_t max_iterations = sign_max_iterations);
    bool verify(std::span<const Byte> message, std::span<const Byte> signature, std::span<const Byte> public_key);
    // Reference-compatible attached form: signature || message.
    std::optional<std::vector<Byte>> sign_attached(std::span<const Byte> message, std::span<const Byte> secret_key);
    std::optional<std::vector<Byte>> open_signed(std::span<const Byte> signed_message, std::span<const Byte> public_key);
    namespace detail
    {
        std::array<Digest256, 3> random_seeds();
    }
}
#include "scheme.hpp"
