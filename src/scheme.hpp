#pragma once
#include "hypericum.hpp"
#include "parameters.hpp"
#include <algorithm>
#include <stdexcept>

namespace hypericum
{
    // Header-only parameterized tree/signature layer; hash and WOTS primitives
    // are shared by every mode. Raw wire formats deliberately carry no mode ID.
    template<Mode M>
    class Hypericum
    {
    public:
        static constexpr auto params = parameters<M>;
        static_assert(params.layers != 0, "Unsupported Hypericum mode");
        static constexpr std::size_t signature_bytes = params.signature_bytes();
        using PublicKey = hypericum::PublicKey;
        using SecretKey = hypericum::SecretKey;
        using KeyPair = hypericum::KeyPair;
        using Signature = std::array<Byte, signature_bytes>;

        static KeyPair generate_keypair(const Digest256 &secret, const Digest256 &prf_seed, const Digest256 &seed)
        {
            Address a;
            a.layer = params.layers - 1;
            const auto root = subtree(secret, seed, 0, params.xmss_height(), a, false);
            KeyPair keys{};
            std::copy(seed.begin(), seed.end(), keys.public_key.begin());
            std::copy(root.begin(), root.end(), keys.public_key.begin() + 32);
            std::copy(secret.begin(), secret.end(), keys.secret_key.begin());
            std::copy(prf_seed.begin(), prf_seed.end(), keys.secret_key.begin() + 32);
            std::copy(keys.public_key.begin(), keys.public_key.end(), keys.secret_key.begin() + 64);
            return keys;
        }

        static KeyPair generate_keypair()
        {
            const auto entropy = detail::random_seeds();
            return generate_keypair(entropy[0], entropy[1], entropy[2]);
        }

        static std::optional<Signature> sign(std::span<const Byte> message, std::span<const Byte> key,
                                              std::uint32_t limit = sign_max_iterations)
        {
            if (key.size() != secret_key_bytes || limit > sign_max_iterations)
                throw std::invalid_argument("Invalid Hypericum key size or salt search limit");
            const auto secret = read(key, 0), prf_seed = read(key, 32);
            const auto seed = read(key, 64), root = read(key, 96);
            Signature sig{};
            const auto r = prf_msg(prf_seed, seed, message);
            write(sig, 0, r);
            Digest512 digest{};
            bool found = false;
            for (std::uint32_t i = 0; i < limit; ++i)
            {
                auto salt = big_endian(i);
                digest = h_msg(r, seed, root, salt, message);
                if (!acceptable(digest))
                    continue;
                std::copy(salt.begin(), salt.end(), sig.begin() + 32);
                found = true;
                break;
            }
            if (!found)
                return std::nullopt;
            Address a = digest_address(digest);
            std::array<Digest256, params.fors_trees> roots{};
            for (unsigned i = 0; i < params.fors_trees; ++i)
            {
                const unsigned index = bits(digest, i * params.fors_height, params.fors_height);
                const unsigned base = i << params.fors_height;
                const auto offset = 36 + i * (params.fors_height + 1) * 32;
                const auto sk = fors_secret(secret, seed, base + index, a);
                write(sig, offset, sk);
                Address leaf_address = a;
                leaf_address.set_type(AddressType::fors_tree);
                leaf_address.chain = 0;
                leaf_address.step = base + index;
                auto node = f(seed, leaf_address, sk);
                for (unsigned h = 0; h < params.fors_height; ++h)
                {
                    const auto sibling = subtree(secret, seed, base + (((index >> h) ^ 1u) << h), h, a, true);
                    write(sig, offset + 32 * (h + 1), sibling);
                    node = parent(seed, a, true, h + 1, (base + index) >> (h + 1), index >> h, node, sibling);
                }
                roots[i] = node;
            }
            Address pk_address = a;
            pk_address.set_type(AddressType::fors_roots);
            auto node = thk(seed, pk_address, roots);
            unsigned leaf = a.keypair;
            auto tree = a.tree;
            for (unsigned layer = 0; layer < params.layers; ++layer)
            {
                a = Address{};
                a.layer = layer;
                a.tree = tree;
                a.keypair = leaf;
                auto wots = wots_sign(node, secret, seed, wots_max_iterations, a);
                if (!wots)
                    return std::nullopt;
                const auto offset = 36 + params.fors_bytes() + layer * params.xmss_bytes();
                const auto packed = wots->bytes();
                std::copy(packed.begin(), packed.end(), sig.begin() + offset);
                // Use the structured signature, never parse freshly packed bytes.
                node = *wots_pk_from_sig(node, *wots, seed, a);
                for (unsigned h = 0; h < params.xmss_height(); ++h)
                {
                    const auto sibling = subtree(secret, seed, ((leaf >> h) ^ 1u) << h, h, a, false);
                    write(sig, offset + wots_signature_bytes + 32 * h, sibling);
                    node = parent(seed, a, false, h + 1, leaf >> (h + 1), leaf >> h, node, sibling);
                }
                leaf = static_cast<unsigned>(tree & ((1u << params.xmss_height()) - 1));
                tree >>= params.xmss_height();
            }
            return sig;
        }

        static bool verify(std::span<const Byte> message, std::span<const Byte> sig, std::span<const Byte> key)
        {
            if (key.size() != public_key_bytes || sig.size() != signature_bytes)
                return false;
            const auto seed = read(key, 0), root = read(key, 32);
            std::array<Byte, 4> salt{};
            std::copy_n(sig.begin() + 32, 4, salt.begin());
            const auto digest = h_msg(read(sig, 0), seed, root, salt, message);
            if (!acceptable(digest))
                return false;
            Address a = digest_address(digest);
            std::array<Digest256, params.fors_trees> roots{};
            for (unsigned i = 0; i < params.fors_trees; ++i)
            {
                const unsigned index = bits(digest, i * params.fors_height, params.fors_height);
                const unsigned global = (i << params.fors_height) + index;
                const auto offset = 36 + i * (params.fors_height + 1) * 32;
                Address leaf_address = a;
                leaf_address.set_type(AddressType::fors_tree);
                leaf_address.chain = 0;
                leaf_address.step = global;
                auto node = f(seed, leaf_address, read(sig, offset));
                for (unsigned h = 0; h < params.fors_height; ++h)
                    node = parent(seed, a, true, h + 1, global >> (h + 1), index >> h,
                                  node, read(sig, offset + 32 * (h + 1)));
                roots[i] = node;
            }
            Address pk_address = a;
            pk_address.set_type(AddressType::fors_roots);
            auto node = thk(seed, pk_address, roots);
            unsigned leaf = a.keypair;
            auto tree = a.tree;
            for (unsigned layer = 0; layer < params.layers; ++layer)
            {
                a = Address{};
                a.layer = layer;
                a.tree = tree;
                a.keypair = leaf;
                const auto offset = 36 + params.fors_bytes() + layer * params.xmss_bytes();
                const auto wots = WotsSignature::parse(sig.subspan(offset, wots_signature_bytes));
                if (!wots)
                    return false;
                const auto recovered = wots_pk_from_sig(node, *wots, seed, a);
                if (!recovered)
                    return false;
                node = *recovered;
                for (unsigned h = 0; h < params.xmss_height(); ++h)
                    node = parent(seed, a, false, h + 1, leaf >> (h + 1), leaf >> h,
                                  node, read(sig, offset + wots_signature_bytes + 32 * h));
                leaf = static_cast<unsigned>(tree & ((1u << params.xmss_height()) - 1));
                tree >>= params.xmss_height();
            }
            return node == root;
        }

        static std::optional<std::vector<Byte>> sign_attached(std::span<const Byte> message, std::span<const Byte> key)
        {
            const auto sig = sign(message, key);
            if (!sig)
                return std::nullopt;
            std::vector<Byte> out(sig->begin(), sig->end());
            out.insert(out.end(), message.begin(), message.end());
            return out;
        }

        static std::optional<std::vector<Byte>> open_signed(std::span<const Byte> input, std::span<const Byte> key)
        {
            if (input.size() < signature_bytes || !verify(input.subspan(signature_bytes), input.first(signature_bytes), key))
                return std::nullopt;
            return std::vector<Byte>(input.begin() + signature_bytes, input.end());
        }

        static bool acceptable(const Digest512 &digest)
        {
            return bits(digest, params.fors_trees * params.fors_height, params.fors_height) == 0;
        }

        static Address digest_address(const Digest512 &digest)
        {
            Address a;
            a.set_type(AddressType::fors_tree);
            const auto offset = params.digest_bytes();
            for (unsigned i = 0; i < params.tree_bits(); ++i)
                a.tree = (a.tree << 1) | bits(digest, static_cast<unsigned>(offset * 8) + i, 1);
            a.keypair = bits(digest, static_cast<unsigned>((offset + (params.tree_bits() + 7) / 8) * 8), params.xmss_height());
            return a;
        }

    private:
        static unsigned bits(const Digest512 &d, unsigned start, unsigned count)
        {
            unsigned value = 0;
            for (unsigned j = 0; j < count; ++j)
                value = (value << 1) | ((d[(start + j) / 8] >> (7 - (start + j) % 8)) & 1);
            return value;
        }
        static Digest256 read(std::span<const Byte> in, std::size_t offset)
        {
            Digest256 out{};
            std::copy_n(in.begin() + offset, 32, out.begin());
            return out;
        }
        static void write(std::span<Byte> out, std::size_t offset, const Digest256 &node)
        {
            std::copy(node.begin(), node.end(), out.begin() + offset);
        }
        static Digest256 fors_secret(const Digest256 &secret, const Digest256 &seed, unsigned index, Address a)
        {
            a.set_type(AddressType::keygen_fors);
            a.chain = 0;
            a.step = index;
            return prf(secret, seed, a);
        }
        static Digest256 parent(const Digest256 &seed, Address a, bool fors, unsigned height, unsigned index,
                                unsigned position, const Digest256 &node, const Digest256 &sibling)
        {
            a.set_type(fors ? AddressType::fors_tree : AddressType::tree);
            a.chain = height;
            a.step = index;
            return (position & 1) ? h_node(seed, a, sibling, node) : h_node(seed, a, node, sibling);
        }
        static Digest256 subtree(const Digest256 &secret, const Digest256 &seed, unsigned start, unsigned height, Address a, bool fors)
        {
            if (height == 0)
            {
                if (!fors)
                {
                    a.keypair = start;
                    return wots_public_key(secret, seed, a);
                }
                const auto sk = fors_secret(secret, seed, start, a);
                a.set_type(AddressType::fors_tree);
                a.chain = 0;
                a.step = start;
                return f(seed, a, sk);
            }
            const auto left = subtree(secret, seed, start, height - 1, a, fors);
            const auto right = subtree(secret, seed, start + (1u << (height - 1)), height - 1, a, fors);
            return parent(seed, a, fors, height, start >> height, 0, left, right);
        }
    };
}