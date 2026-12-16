#include "wotsc.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace hypericum;
#ifdef HYPERICUM_CROSSCHECK
extern "C"
{
    void streebog_digest_f(const Byte *, std::size_t, Byte *, unsigned);
    int ref_wots(const Byte *, const Byte *, const Byte *, Byte *, Byte *, Byte *, Byte *);
    void ref_address(unsigned, unsigned, unsigned, Byte *);
    void ref_hashes(const Byte *, const Byte *, const Byte *, const Byte *, Byte *);
}
#endif
void check(bool ok, const char *name)
{
    if (!ok)
        throw std::runtime_error(name);
}
std::vector<Byte> hex(std::string text)
{
    std::vector<Byte> out;
    for (std::size_t i = 0; i < text.size(); i += 2)
        out.push_back(static_cast<Byte>(std::stoul(text.substr(i, 2), nullptr, 16)));
    return out;
}
template <class T>
void rfc_equal(const T &digest, const std::string &expected)
{
    auto bytes = hex(expected);
    std::reverse(bytes.begin(), bytes.end());
    check(std::equal(digest.begin(), digest.end(), bytes.begin(), bytes.end()), "RFC digest mismatch");
}
void hash_tests()
{
    const std::string m = "012345678901234567890123456789012345678901234567890123456789012";
    std::span<const Byte> input(reinterpret_cast<const Byte *>(m.data()), m.size());
    rfc_equal(streebog256(input), "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d");
    rfc_equal(streebog512(input), "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b");
    auto m2 = hex("fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1");
    std::reverse(m2.begin(), m2.end());
    rfc_equal(streebog256(m2), "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d");
    rfc_equal(streebog512(m2), "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e");
    for (auto n : {0, 1, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1024, 4097})
    {
        std::vector<Byte> data(n);
        for (int i = 0; i < n; ++i)
            data[i] = static_cast<Byte>(i * 37 + 11);
        Streebog h256, h512(Streebog::Size::bits512);
        for (auto b : data)
        {
            h256.update(std::span(&b, 1));
            h512.update(std::span(&b, 1));
        }
        h256.update({});
        check(h256.digest256() == streebog256(data), "streaming 256");
        check(h512.digest() == streebog512(data), "streaming 512");
        check(h256.digest256() == h256.digest256(), "repeat finalization");
#ifdef HYPERICUM_CROSSCHECK
        Digest256 ref256{};
        Digest512 ref512{};
        Byte empty = 0;
        auto p = data.empty() ? &empty : data.data();
        streebog_digest_f(p, data.size(), ref256.data(), 256);
        streebog_digest_f(p, data.size(), ref512.data(), 512);
        check(ref256 == h256.digest256(), "reference 256");
        check(ref512 == h512.digest(), "reference 512");
#endif
    }
    std::cout << "Streebog RFC, streaming and boundary tests passed\n";
}

void wots_tests()
{
    for (unsigned trial = 0; trial < 3; ++trial)
    {
        Digest256 sk{}, seed{}, msg{};
        for (unsigned i = 0; i < 32; ++i)
        {
            sk[i] = static_cast<Byte>(i + trial);
            seed[i] = static_cast<Byte>(255 - i + trial);
            msg[i] = static_cast<Byte>(3 * i + trial);
        }
        const auto pk = wots_public_key(sk, seed);
        const auto sig = wots_sign(msg, sk, seed);
        check(sig.has_value(), "salt search");
        check(wots_verify(msg, *sig, seed, pk), "roundtrip");
        check(!wots_sign(msg, sk, seed, 0), "salt search exhaustion");
        auto packed = sig->bytes();
        auto parsed = WotsSignature::parse(packed);
        check(parsed && parsed->bytes() == packed, "signature encoding");
        check(!WotsSignature::parse(std::span(packed).first(2051)), "short signature");
        check(!WotsSignature::parse(std::vector<Byte>(2053)), "long signature");
        auto bad = *sig;
        bad.elements[0][0] ^= 1;
        check(!wots_verify(msg, bad, seed, pk), "signature tamper");
        bad = *sig;
        bad.salt[3] ^= 1;
        check(!wots_verify(msg, bad, seed, pk), "salt tamper");
        auto wrong = msg;
        wrong[0] ^= 1;
        check(!wots_verify(wrong, *sig, seed, pk), "message tamper");
        wrong = pk;
        wrong[0] ^= 1;
        check(!wots_verify(msg, *sig, seed, wrong), "wrong public key");
        wrong = seed;
        wrong[0] ^= 1;
        check(!wots_verify(msg, *sig, wrong, pk), "wrong seed");
#ifdef HYPERICUM_CROSSCHECK
        Digest256 refpk{}, recovered{};
        std::array<Byte, 2052> refsig{};
        std::array<Byte, 2048> refsk{};
        check(ref_wots(sk.data(), seed.data(), msg.data(), refpk.data(), refsig.data(), recovered.data(), refsk.data()) == 0, "reference WOTS status");
        check(refpk == pk && recovered == pk, "reference WOTS public key");
        check(refsig == packed, "reference full signature");
        auto secret = wots_secret_key(sk, seed);
        for (unsigned i = 0; i < 64; ++i)
            check(std::equal(secret[i].begin(), secret[i].end(), refsk.begin() + 32 * i), "reference secret element");
        std::array<Byte, 128> hashes{};
        ref_hashes(sk.data(), seed.data(), msg.data(), refsk.data(), hashes.data());
        const std::array<Digest256, 4> ours = {f(seed, Address{AddressType::wots_hash, 7, 13}, msg), prf(sk, seed, Address{AddressType::keygen_wots, 7}), thl(seed, Address{AddressType::wots_pk}, secret), h_select(seed, Address{AddressType::sign_msg}, {0, 1, 2, 3}, msg)};
        for (unsigned i = 0; i < 4; ++i)
            check(std::equal(ours[i].begin(), ours[i].end(), hashes.begin() + 32 * i), "reference hash wrapper");
#endif
    }
    check(chain(Digest256{}, Digest256{}, 0, 15, 0) == Digest256{}, "zero chain");
    bool threw = false;
    try
    {
        (void)chain(Digest256{}, Digest256{}, 0, 15, 1);
    }
    catch (const std::invalid_argument &)
    {
        threw = true;
    }
    check(threw, "invalid chain");
    Digest256 nib{};
    nib[0] = 0xab;
    auto digits = unpack_nibbles(nib);
    check(digits[0] == 10 && digits[1] == 11, "nibble order");
    for (auto type : {AddressType::wots_hash, AddressType::wots_pk, AddressType::sign_msg, AddressType::keygen_wots})
    {
        Address a{type, 0x12345678, 0xabcdef01};
#ifdef HYPERICUM_CROSSCHECK
        std::array<Byte, 28> ref{};
        ref_address(static_cast<unsigned>(type), a.chain, a.step, ref.data());
        check(ref == a.bytes(), "reference address");
#endif
        a.set_suffix(0x1020304050607080ULL);
        if (type == AddressType::wots_hash)
            check(a.chain == 0x10203040 && a.step == 0x50607080, "suffix hash");
        if (type == AddressType::keygen_wots)
            check(a.chain == 0x10203040 && a.step == 0xabcdef01, "suffix keygen");
    }
    std::cout << "WOTS-C roundtrip, rejection, encoding and reference tests passed\n";
}
int main()
{
    try
    {
        hash_tests();
        wots_tests();
        std::cout << "All tests passed\n";
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
