#include "hypericum.hpp"
#include <algorithm>
#include <stdexcept>
namespace hypericum
{
    namespace
    {
        Digest256 node_at(std::span<const Byte> bytes, std::size_t offset)
        {
            Digest256 out{};
            std::copy_n(bytes.begin() + offset, 32, out.begin());
            return out;
        }
        bool acceptable(const Digest512 &digest) { return (digest[41] & 7) == 0 && (digest[42] & 0xfc) == 0; }
        Address fors_address(const Digest512 &digest)
        {
            Address address;
            address.set_type(AddressType::fors_tree);
            for (unsigned i = 43; i < 51; ++i)
                address.tree = (address.tree << 8) | digest[i];
            address.tree >>= 1;
            address.keypair = digest[51] >> 5;
            return address;
        }
    }
    KeyPair generate_keypair(const Digest256 &secret_seed, const Digest256 &secret_prf, const Digest256 &public_seed)
    {
        KeyPair out;
        const auto root = hypertree_root(secret_seed, public_seed);
        std::copy(public_seed.begin(), public_seed.end(), out.public_key.begin());
        std::copy(root.begin(), root.end(), out.public_key.begin() + 32);
        std::copy(secret_seed.begin(), secret_seed.end(), out.secret_key.begin());
        std::copy(secret_prf.begin(), secret_prf.end(), out.secret_key.begin() + 32);
        std::copy(out.public_key.begin(), out.public_key.end(), out.secret_key.begin() + 64);
        return out;
    }
    std::optional<Signature> sign(std::span<const Byte> message, std::span<const Byte> secret_key, std::uint32_t max_iterations)
    {
        if (secret_key.size() != secret_key_bytes)
            throw std::invalid_argument("Hypericum secret key must be 128 bytes");
        if (max_iterations > sign_max_iterations)
            throw std::invalid_argument("signature salt limit exceeds parameter set");
        const auto secret = node_at(secret_key, 0), secret_prf = node_at(secret_key, 32);
        const auto seed = node_at(secret_key, 64), root = node_at(secret_key, 96);
        Signature out{};
        const auto r = prf_msg(secret_prf, seed, message);
        std::copy(r.begin(), r.end(), out.begin());
        Digest512 digest{};
        bool found = false;
        for (std::uint32_t i = 0; i < max_iterations; ++i)
        {
            auto salt = big_endian(i);
            digest = h_msg(r, seed, root, salt, message);
            if (acceptable(digest))
            {
                std::copy(salt.begin(), salt.end(), out.begin() + 32);
                found = true;
                break;
            }
        }
        if (!found)
            return std::nullopt;
        const auto address = fors_address(digest);
        const auto fors = fors_sign(digest, secret, seed, address);
        std::copy(fors.begin(), fors.end(), out.begin() + 36);
        auto fors_pk = fors_pk_from_sig(digest, fors, seed, address);
        if (!fors_pk)
            return std::nullopt;
        auto ht = hypertree_sign(*fors_pk, secret, seed, address.tree, address.keypair);
        if (!ht)
            return std::nullopt;
        std::copy(ht->begin(), ht->end(), out.begin() + 36 + fors_signature_bytes);
        return out;
    }
    bool verify(std::span<const Byte> message, std::span<const Byte> signature, std::span<const Byte> public_key)
    {
        if (signature.size() != signature_bytes || public_key.size() != public_key_bytes)
            return false;
        const auto seed = node_at(public_key, 0), root = node_at(public_key, 32), r = node_at(signature, 0);
        std::array<Byte, 4> salt{};
        std::copy_n(signature.begin() + 32, 4, salt.begin());
        const auto digest = h_msg(r, seed, root, salt, message);
        if (!acceptable(digest))
            return false;
        const auto address = fors_address(digest);
        auto fors_pk = fors_pk_from_sig(digest, signature.subspan(36, fors_signature_bytes), seed, address);
        if (!fors_pk)
            return false;
        auto recovered = hypertree_pk_from_sig(*fors_pk, signature.subspan(36 + fors_signature_bytes), seed, address.tree, address.keypair);
        if (!recovered)
            return false;
        unsigned difference = 0;
        for (unsigned i = 0; i < 32; ++i)
            difference |= root[i] ^ (*recovered)[i];
        return difference == 0;
    }
    std::optional<std::vector<Byte>> sign_attached(std::span<const Byte> message, std::span<const Byte> secret_key)
    {
        auto sig = sign(message, secret_key);
        if (!sig)
            return std::nullopt;
        std::vector<Byte> out(sig->begin(), sig->end());
        out.insert(out.end(), message.begin(), message.end());
        return out;
    }
    std::optional<std::vector<Byte>> open_signed(std::span<const Byte> signed_message, std::span<const Byte> public_key)
    {
        if (signed_message.size() < signature_bytes)
            return std::nullopt;
        const auto message = signed_message.subspan(signature_bytes);
        if (!verify(message, signed_message.first(signature_bytes), public_key))
            return std::nullopt;
        return std::vector<Byte>(message.begin(), message.end());
    }
}
