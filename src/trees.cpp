#include "trees.hpp"
#include <algorithm>
#include <stdexcept>
namespace hypericum
{
    namespace
    {
        Digest256 read_node(std::span<const Byte> bytes)
        {
            Digest256 out{};
            std::copy_n(bytes.begin(), 32, out.begin());
            return out;
        }
        Digest256 xmss_subtree(const Digest256 &secret, const Digest256 &seed, unsigned start, unsigned height, Address address)
        {
            if (height == 0)
            {
                address.keypair = start;
                return wots_public_key(secret, seed, address);
            }
            const auto left = xmss_subtree(secret, seed, start, height - 1, address);
            const auto right = xmss_subtree(secret, seed, start + (1u << (height - 1)), height - 1, address);
            address.set_type(AddressType::tree);
            address.chain = height;
            address.step = start >> height;
            return h_node(seed, address, left, right);
        }
        Digest256 fors_secret(const Digest256 &secret, const Digest256 &seed, unsigned index, Address address)
        {
            address.set_type(AddressType::keygen_fors);
            address.chain = 0;
            address.step = index;
            return prf(secret, seed, address);
        }
        Digest256 fors_subtree(const Digest256 &secret, const Digest256 &seed, unsigned start, unsigned height, Address address)
        {
            if (height == 0)
            {
                const auto sk = fors_secret(secret, seed, start, address);
                address.set_type(AddressType::fors_tree);
                address.chain = 0;
                address.step = start;
                return f(seed, address, sk);
            }
            const auto left = fors_subtree(secret, seed, start, height - 1, address);
            const auto right = fors_subtree(secret, seed, start + (1u << (height - 1)), height - 1, address);
            address.set_type(AddressType::fors_tree);
            address.chain = height;
            address.step = start >> height;
            return h_node(seed, address, left, right);
        }
        std::array<unsigned, fors_trees> indices(const Digest512 &digest)
        {
            std::array<unsigned, fors_trees> out{};
            for (unsigned i = 0; i < fors_trees; ++i)
                for (unsigned j = 0; j < fors_height; ++j)
                {
                    unsigned bit = i * fors_height + j;
                    out[i] = (out[i] << 1) | ((digest[bit / 8] >> (7 - bit % 8)) & 1);
                }
            return out;
        }
    }
    Digest256 xmss_root(const Digest256 &secret, const Digest256 &seed, Address address)
    {
        return xmss_subtree(secret, seed, 0, xmss_height, address);
    }
    std::optional<XmssSignature> xmss_sign(const Digest256 &message, const Digest256 &secret, const Digest256 &seed, unsigned leaf, Address address)
    {
        if (leaf >= 8)
            throw std::invalid_argument("XMSS leaf out of range");
        address.keypair = leaf;
        auto wots = wots_sign(message, secret, seed, wots_max_iterations, address);
        if (!wots)
            return std::nullopt;
        XmssSignature out{};
        auto packed = wots->bytes();
        std::copy(packed.begin(), packed.end(), out.begin());
        for (unsigned h = 0; h < xmss_height; ++h)
        {
            auto node = xmss_subtree(secret, seed, ((leaf >> h) ^ 1u) << h, h, address);
            std::copy(node.begin(), node.end(), out.begin() + wots_signature_bytes + 32 * h);
        }
        return out;
    }
    std::optional<Digest256> xmss_pk_from_sig(const Digest256 &message, std::span<const Byte> signature, const Digest256 &seed, unsigned leaf, Address address)
    {
        if (signature.size() != xmss_signature_bytes || leaf >= 8)
            return std::nullopt;
        auto wots = WotsSignature::parse(signature.first(wots_signature_bytes));
        address.keypair = leaf;
        auto node = wots_pk_from_sig(message, *wots, seed, address);
        if (!node)
            return std::nullopt;
        address.set_type(AddressType::tree);
        for (unsigned h = 0; h < xmss_height; ++h)
        {
            address.chain = h + 1;
            address.step = leaf >> (h + 1);
            auto auth = read_node(signature.subspan(wots_signature_bytes + 32 * h, 32));
            *node = ((leaf >> h) & 1) ? h_node(seed, address, auth, *node) : h_node(seed, address, *node, auth);
        }
        return node;
    }
    ForsSignature fors_sign(const Digest512 &digest, const Digest256 &secret, const Digest256 &seed, Address address)
    {
        ForsSignature out{};
        auto selected = indices(digest);
        for (unsigned i = 0; i < fors_trees; ++i)
        {
            auto sk = fors_secret(secret, seed, i * 512 + selected[i], address);
            const std::size_t offset = i * 320;
            std::copy(sk.begin(), sk.end(), out.begin() + offset);
            for (unsigned h = 0; h < fors_height; ++h)
            {
                auto node = fors_subtree(secret, seed, i * 512 + (((selected[i] >> h) ^ 1u) << h), h, address);
                std::copy(node.begin(), node.end(), out.begin() + offset + 32 * (h + 1));
            }
        }
        return out;
    }
    std::optional<Digest256> fors_pk_from_sig(const Digest512 &digest, std::span<const Byte> signature, const Digest256 &seed, Address address)
    {
        if (signature.size() != fors_signature_bytes)
            return std::nullopt;
        auto selected = indices(digest);
        std::array<Digest256, fors_trees> roots{};
        address.set_type(AddressType::fors_tree);
        for (unsigned i = 0; i < fors_trees; ++i)
        {
            address.chain = 0;
            address.step = i * 512 + selected[i];
            auto node = f(seed, address, read_node(signature.subspan(i * 320, 32)));
            for (unsigned h = 0; h < fors_height; ++h)
            {
                address.chain = h + 1;
                address.step >>= 1;
                auto auth = read_node(signature.subspan(i * 320 + 32 * (h + 1), 32));
                node = ((selected[i] >> h) & 1) ? h_node(seed, address, auth, node) : h_node(seed, address, node, auth);
            }
            roots[i] = node;
        }
        address.set_type(AddressType::fors_roots);
        return thk(seed, address, roots);
    }
}
