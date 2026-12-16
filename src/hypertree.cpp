#include "trees.hpp"
#include <algorithm>
namespace hypericum
{
    Digest256 hypertree_root(const Digest256 &secret, const Digest256 &seed)
    {
        Address address;
        address.layer = hypertree_layers - 1;
        return xmss_root(secret, seed, address);
    }
    std::optional<HypertreeSignature> hypertree_sign(const Digest256 &message, const Digest256 &secret, const Digest256 &seed, std::uint64_t tree, unsigned leaf)
    {
        HypertreeSignature out{};
        auto node = message;
        for (unsigned layer = 0; layer < hypertree_layers; ++layer)
        {
            Address address;
            address.layer = layer;
            address.tree = tree;
            auto sig = xmss_sign(node, secret, seed, leaf, address);
            if (!sig)
                return std::nullopt;
            std::copy(sig->begin(), sig->end(), out.begin() + layer * xmss_signature_bytes);
            if (layer + 1 < hypertree_layers)
            {
                auto recovered = xmss_pk_from_sig(node, *sig, seed, leaf, address);
                if (!recovered)
                    return std::nullopt;
                node = *recovered;
            }
            leaf = static_cast<unsigned>(tree & 7);
            tree >>= 3;
        }
        return out;
    }
    std::optional<Digest256> hypertree_pk_from_sig(const Digest256 &message, std::span<const Byte> signature, const Digest256 &seed, std::uint64_t tree, unsigned leaf)
    {
        if (signature.size() != hypertree_signature_bytes || leaf >= 8 || (tree >> 63) != 0)
            return std::nullopt;
        auto node = message;
        for (unsigned layer = 0; layer < hypertree_layers; ++layer)
        {
            Address address;
            address.layer = layer;
            address.tree = tree;
            auto recovered = xmss_pk_from_sig(node, signature.subspan(layer * xmss_signature_bytes, xmss_signature_bytes), seed, leaf, address);
            if (!recovered)
                return std::nullopt;
            node = *recovered;
            leaf = static_cast<unsigned>(tree & 7);
            tree >>= 3;
        }
        return node;
    }
}
