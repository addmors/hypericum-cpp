#pragma once
#include "wotsc.hpp"
namespace hypericum {
// b_256_64 only: FORS+C uses 37 revealed trees plus one constrained digest index.
// All serialized nodes are 32 bytes, in the reference byte-stream order.

inline constexpr unsigned xmss_height=3, hypertree_layers=22, fors_height=9, fors_trees=37;
inline constexpr std::size_t xmss_signature_bytes=wots_signature_bytes+3*32;
inline constexpr std::size_t fors_signature_bytes=37*10*32;
inline constexpr std::size_t hypertree_signature_bytes=22*xmss_signature_bytes;
using XmssSignature=std::array<Byte,xmss_signature_bytes>;
using ForsSignature=std::array<Byte,fors_signature_bytes>;
using HypertreeSignature=std::array<Byte,hypertree_signature_bytes>;
Digest256 xmss_root(const Digest256 &secret,const Digest256 &seed,Address address);
std::optional<XmssSignature> xmss_sign(const Digest256 &message,const Digest256 &secret,const Digest256 &seed,unsigned leaf,Address address);
std::optional<Digest256> xmss_pk_from_sig(const Digest256 &message,std::span<const Byte> signature,const Digest256 &seed,unsigned leaf,Address address);
ForsSignature fors_sign(const Digest512 &digest,const Digest256 &secret,const Digest256 &seed,Address address);
std::optional<Digest256> fors_pk_from_sig(const Digest512 &digest,std::span<const Byte> signature,const Digest256 &seed,Address address);
Digest256 hypertree_root(const Digest256 &secret,const Digest256 &seed);
std::optional<HypertreeSignature> hypertree_sign(const Digest256 &message,const Digest256 &secret,const Digest256 &seed,std::uint64_t tree,unsigned leaf);
std::optional<Digest256> hypertree_pk_from_sig(const Digest256 &message,std::span<const Byte> signature,const Digest256 &seed,std::uint64_t tree,unsigned leaf);
}
