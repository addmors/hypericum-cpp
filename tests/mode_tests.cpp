#include "hypericum.hpp"
#include <iostream>
#include <stdexcept>
#include <string_view>

using namespace hypericum;
#ifdef HYPERICUM_MODE_REFERENCE
extern "C" int ref_keypair_seeds(const unsigned char *, unsigned char *, unsigned char *);
extern "C" int ref_full_sign(const unsigned char *, const unsigned char *, std::size_t, unsigned char *);
extern "C" int ref_full_verify(const unsigned char *, const unsigned char *, const unsigned char *, std::size_t);
#endif
static void require(bool condition, const char *message)
{
    if (!condition)
        throw std::runtime_error(message);
}

template<Mode M>
void check_parameters(std::size_t size)
{
    using Scheme = Hypericum<M>;
    constexpr auto p = Scheme::params;
    require(sizeof(typename Scheme::Signature) == size, "Signature size mismatch");
    Digest512 digest{};
    require(Scheme::acceptable(digest), "Zero suffix rejected");
    for (unsigned bit = p.fors_trees * p.fors_height; bit < (p.fors_trees + 1) * p.fors_height; ++bit)
    {
        digest[bit / 8] = static_cast<Byte>(1u << (7 - bit % 8));
        require(!Scheme::acceptable(digest), "Nonzero constrained bit accepted");
        digest[bit / 8] = 0;
    }
    digest.fill(255);
    const auto a = Scheme::digest_address(digest);
    require(a.tree == ((std::uint64_t{1} << p.tree_bits()) - 1), "Tree address mismatch");
    require(a.keypair == ((1u << p.xmss_height()) - 1), "Leaf address mismatch");
    // Check every digest bit independently, including byte-aligned padding.
    for (unsigned bit = 0; bit < 512; ++bit)
    {
        digest.fill(0);
        digest[bit / 8] = static_cast<Byte>(1u << (7 - bit % 8));
        const auto address = Scheme::digest_address(digest);
        const unsigned tree_start = static_cast<unsigned>(p.digest_bytes() * 8);
        const unsigned leaf_start = tree_start + ((p.tree_bits() + 7) / 8) * 8;
        const auto tree = bit >= tree_start && bit < tree_start + p.tree_bits()
            ? std::uint64_t{1} << (tree_start + p.tree_bits() - 1 - bit) : 0;
        const auto leaf = bit >= leaf_start && bit < leaf_start + p.xmss_height()
            ? 1u << (leaf_start + p.xmss_height() - 1 - bit) : 0;
        require(address.tree == tree && address.keypair == leaf, "Digest bit extraction mismatch");
    }
    typename Scheme::Signature invalid{};
    PublicKey key{};
    require(!Scheme::verify({}, std::span<const Byte>(invalid).first(size - 1), key), "Truncated signature accepted");
    require(!Scheme::verify({}, invalid, std::span<const Byte>(key).first(63)), "Truncated key accepted");
    // Instantiate complete signing/keygen/attached APIs for every mode without
    // forcing costly large-tree operations into the fast structural test.
    [[maybe_unused]] auto seeded_keygen = static_cast<KeyPair (*)(const Digest256 &, const Digest256 &, const Digest256 &)>(&Scheme::generate_keypair);
    [[maybe_unused]] auto os_keygen = static_cast<KeyPair (*)()>(&Scheme::generate_keypair);
    [[maybe_unused]] auto signer = &Scheme::sign;
    [[maybe_unused]] auto attached = &Scheme::sign_attached;
    [[maybe_unused]] auto opener = &Scheme::open_signed;
    std::cout << p.name << ": parameters/addressing OK, signature " << size << " bytes\n";
}

template<Mode M>
void roundtrip()
{
    using Scheme = Hypericum<M>;
    Digest256 secret{}, prf_seed{}, seed{};
    for (unsigned i = 0; i < 32; ++i)
    {
        secret[i] = static_cast<Byte>(i);
        prf_seed[i] = static_cast<Byte>(32 + i);
        seed[i] = static_cast<Byte>(64 + i);
    }
    const std::array<Byte, 5> message{'p', 'i', 's', 'u', 'n'};
    std::cout << Scheme::params.name << ": key generation/signing..." << std::endl;
    const auto keys = Scheme::generate_keypair(secret, prf_seed, seed);
    require(!Scheme::sign(message, keys.secret_key, 0), "Zero search limit accepted");
    auto sig = Scheme::sign(message, keys.secret_key);
    require(sig.has_value(), "Signing failed");
    require(Scheme::verify(message, *sig, keys.public_key), "Roundtrip failed");
#ifdef HYPERICUM_MODE_REFERENCE
    if constexpr (M == Mode::HYPERICUM_MODE_REFERENCE)
    {
        std::array<Byte, 96> seeds{};
        for (unsigned i = 0; i < 96; ++i) seeds[i] = static_cast<Byte>(i);
        SecretKey ref_sk{};
        PublicKey ref_pk{};
        typename Scheme::Signature ref_sig{};
        require(ref_keypair_seeds(seeds.data(), ref_sk.data(), ref_pk.data()) == 0, "Reference keygen failed");
        require(ref_sk == keys.secret_key && ref_pk == keys.public_key, "Reference keys differ");
        require(ref_full_verify(ref_pk.data(), sig->data(), message.data(), message.size()) == 0, "Reference rejected C++ signature");
        require(ref_full_sign(ref_sk.data(), message.data(), message.size(), ref_sig.data()) == 0, "Reference sign failed");
        require(ref_sig == *sig, "Reference signature bytes differ");
        require(Scheme::verify(message, ref_sig, ref_pk), "C++ rejected reference signature");
        std::cout << Scheme::params.name << ": exact C reference cross-check OK\n";
    }
#endif
    auto changed = message;
    changed[0] ^= 1;
    require(!Scheme::verify(changed, *sig, keys.public_key), "Wrong message accepted");
    for (const auto offset : {std::size_t{36}, std::size_t{68}, std::size_t{36} + Scheme::params.fors_bytes(), Scheme::signature_bytes - 1})
    {
        (*sig)[offset] ^= 1;
        require(!Scheme::verify(message, *sig, keys.public_key), "Tampering accepted");
        (*sig)[offset] ^= 1;
    }
    if constexpr (M == Mode::b_256_64)
    {
        const auto legacy = hypericum::sign(message, keys.secret_key);
        require(legacy && *legacy == *sig, "Legacy signature mismatch");
        require(hypericum::generate_keypair(secret, prf_seed, seed).public_key == keys.public_key, "Legacy root mismatch");
    }
    std::vector<Byte> attached(sig->begin(), sig->end());
    attached.insert(attached.end(), message.begin(), message.end());
    const auto opened = Scheme::open_signed(attached, keys.public_key);
    require(opened && std::equal(opened->begin(), opened->end(), message.begin(), message.end()), "Attached open failed");
    std::cout << Scheme::params.name << ": full roundtrip/tampering OK\n";
}

int main(int argc, char **argv)
{
    try
    {
        check_parameters<Mode::b_128_20>(16376);
        check_parameters<Mode::b_256_20>(27392);
        check_parameters<Mode::b_256_64>(59132);
        check_parameters<Mode::m_128_20>(9772);
        check_parameters<Mode::m_256_20>(13484);
        check_parameters<Mode::m_256_64>(18932);
        const std::string_view requested = argc > 1 ? argv[1] : "";
        if (requested == "b_128_20") roundtrip<Mode::b_128_20>();
        else if (requested == "b_256_20") roundtrip<Mode::b_256_20>();
        else if (requested == "b_256_64") roundtrip<Mode::b_256_64>();
        else if (requested == "m_128_20") roundtrip<Mode::m_128_20>();
        else if (requested == "m_256_20") roundtrip<Mode::m_256_20>();
        else if (requested == "m_256_64") roundtrip<Mode::m_256_64>();
        else if (!requested.empty()) throw std::invalid_argument("Unknown mode");
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << '\n';
        return 1;
    }
}