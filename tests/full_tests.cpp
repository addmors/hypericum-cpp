#include "hypericum.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <vector>
using namespace hypericum;
#ifdef HYPERICUM_CROSSCHECK
extern "C"
{
    int ref_keypair_seeds(const Byte *, Byte *, Byte *);
    int ref_full_sign(const Byte *, const Byte *, std::size_t, Byte *);
    int ref_full_verify(const Byte *, const Byte *, const Byte *, std::size_t);
    void ref_full_address(unsigned, unsigned, unsigned long long, unsigned, unsigned, unsigned, Byte *);
}
#endif
void require(bool ok, const char *what)
{
    if (!ok)
        throw std::runtime_error(what);
}
void test_case(unsigned trial, std::size_t length)
{
    const auto start = std::chrono::steady_clock::now();
    Digest256 sk{}, prf_seed{}, seed{};
    std::array<Byte, 96> material{};
    for (unsigned i = 0; i < 32; ++i)
    {
        sk[i] = static_cast<Byte>(i + trial * 17);
        prf_seed[i] = static_cast<Byte>(63 - i + trial * 11);
        seed[i] = static_cast<Byte>(i * 7 + trial);
        material[i] = sk[i];
        material[32 + i] = prf_seed[i];
        material[64 + i] = seed[i];
    }
    std::vector<Byte> message(length);
    for (std::size_t i = 0; i < length; ++i)
        message[i] = static_cast<Byte>(i * 29 + trial);
    const auto keys = generate_keypair(sk, prf_seed, seed);
    std::cout << "case " << trial << ": keys generated, message length " << length << std::endl;
#ifdef HYPERICUM_CROSSCHECK
    SecretKey refsk{};
    PublicKey refpk{};
    require(ref_keypair_seeds(material.data(), refsk.data(), refpk.data()) == 0, "C keygen failure");
    require(refsk == keys.secret_key && refpk == keys.public_key, "key bytes differ");
#endif
    auto sig = sign(message, keys.secret_key);
    require(sig.has_value(), "C++ sign failure");
    require(verify(message, *sig, keys.public_key), "C++ self verify");
    require(!sign(message, keys.secret_key, 0), "search exhaustion");
    std::cout << "case " << trial << ": C++ signature verified" << std::endl;
#ifdef HYPERICUM_CROSSCHECK
    Byte empty = 0;
    const auto p = message.empty() ? &empty : message.data();
    require(ref_full_verify(keys.public_key.data(), sig->data(), p, message.size()) == 0, "C rejected C++ signature");
    Signature csig{};
    require(ref_full_sign(refsk.data(), p, message.size(), csig.data()) == 0, "C sign failure");
    require(ref_full_verify(refpk.data(), csig.data(), p, message.size()) == 0, "C self verify");
    require(verify(message, csig, keys.public_key), "C++ rejected C signature");
    if (csig != *sig)
    {
        auto mismatch = std::mismatch(csig.begin(), csig.end(), sig->begin());
        std::cerr << "first signature mismatch at " << (mismatch.first - csig.begin()) << std::endl;
        throw std::runtime_error("signature bytes differ");
    }
    std::cout << "case " << trial << ": both cross-verification directions and all " << signature_bytes << " bytes match" << std::endl;
#endif
    for (std::size_t offset : {std::size_t{0}, std::size_t{32}, std::size_t{36}, std::size_t{68}, std::size_t{36 + fors_signature_bytes}, std::size_t{36 + fors_signature_bytes + 2048}, std::size_t{36 + fors_signature_bytes + 2052}, signature_bytes - 1})
    {
        auto bad = *sig;
        bad[offset] ^= 1;
        require(!verify(message, bad, keys.public_key), "tampered signature accepted");
    }
    auto wrong_message = message;
    wrong_message.push_back(0x42);
    require(!verify(wrong_message, *sig, keys.public_key), "wrong message accepted");
    for (unsigned offset : {0u, 32u})
    {
        auto wrong_key = keys.public_key;
        wrong_key[offset] ^= 1;
        require(!verify(message, *sig, wrong_key), "wrong key accepted");
    }
    require(!verify(message, std::span(*sig).first(signature_bytes - 1), keys.public_key), "truncated signature");
    auto longsig = std::vector<Byte>(sig->begin(), sig->end());
    longsig.push_back(0);
    require(!verify(message, longsig, keys.public_key), "long signature");
    require(!verify(message, *sig, std::span(keys.public_key).first(63)), "short key");
    std::vector<Byte> attached(sig->begin(), sig->end());
    attached.insert(attached.end(), message.begin(), message.end());
    auto opened = open_signed(attached, keys.public_key);
    require(opened && *opened == message, "attached open");
    require(!open_signed(std::span(attached).first(35), keys.public_key), "short attached input");
    if (trial == 0)
    {
        auto signed_again = sign_attached(message, keys.secret_key);
        require(signed_again && *signed_again == attached, "attached signing/determinism");
    }
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::cout << "case " << trial << ": rejection tests passed, " << elapsed << " s" << std::endl;
}
int main()
{
    try
    {
        static_assert(signature_bytes == 59132);
#ifdef HYPERICUM_CROSSCHECK
        for (unsigned type = 0; type < 8; ++type)
        {
            Address a;
            a.layer = 21;
            a.tree = 0x76543210abcdef98ULL;
            a.keypair = 7;
            a.set_type(static_cast<AddressType>(type));
            a.chain = 0x12345678;
            a.step = 0xabcdef01;
            std::array<Byte, 28> expected{};
            ref_full_address(type, 21, a.tree, 7, a.chain, a.step, expected.data());
            require(a.bytes() == expected, "full ADRS mismatch");
        }
#endif
        test_case(0, 0);
        test_case(1, 33);
        test_case(2, 1025);
        auto os_keys = generate_keypair();
        require(std::equal(os_keys.public_key.begin(), os_keys.public_key.end(), os_keys.secret_key.begin() + 64), "OS keygen packing");
        bool threw = false;
        try
        {
            (void)sign({}, std::span(os_keys.secret_key).first(127));
        }
        catch (const std::invalid_argument &)
        {
            threw = true;
        }
        require(threw, "invalid secret key size");
        std::cout << "All full Hypericum tests passed" << std::endl;
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
