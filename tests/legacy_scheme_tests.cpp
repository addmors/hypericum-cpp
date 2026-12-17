#include "hypericum.hpp"
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace hypericum;
using Scheme = Hypericum<Mode::b_256_64>;

static void require(bool condition, const char *message)
{
    if (!condition)
        throw std::runtime_error(message);
}

static void crosscheck(unsigned trial, std::size_t length)
{
    const auto start = std::chrono::steady_clock::now();
    Digest256 secret{}, prf_seed{}, seed{};
    for (unsigned i = 0; i < 32; ++i)
    {
        secret[i] = static_cast<Byte>(i + trial * 17);
        prf_seed[i] = static_cast<Byte>(63 - i + trial * 11);
        seed[i] = static_cast<Byte>(i * 7 + trial);
    }
    std::vector<Byte> message(length);
    for (std::size_t i = 0; i < length; ++i)
        message[i] = static_cast<Byte>(i * 29 + trial);

    const auto legacy_keys = hypericum::generate_keypair(secret, prf_seed, seed);
    const auto scheme_keys = Scheme::generate_keypair(secret, prf_seed, seed);
    require(legacy_keys.public_key == scheme_keys.public_key, "Public keys differ");
    require(legacy_keys.secret_key == scheme_keys.secret_key, "Secret keys differ");

    const auto legacy_sig = hypericum::sign(message, legacy_keys.secret_key);
    require(legacy_sig.has_value(), "Legacy signing failed");
    require(Scheme::verify(message, *legacy_sig, scheme_keys.public_key),
            "Scheme rejected legacy signature");
    std::cout << "case " << trial << " (" << length
              << " bytes): legacy sign -> Scheme verify OK" << std::endl;

    const auto scheme_sig = Scheme::sign(message, scheme_keys.secret_key);
    require(scheme_sig.has_value(), "Scheme signing failed");
    require(hypericum::verify(message, *scheme_sig, legacy_keys.public_key),
            "Legacy rejected Scheme signature");
    require(*legacy_sig == *scheme_sig, "Signature bytes differ");
    std::cout << "case " << trial
              << ": Scheme sign -> legacy verify OK; keys and all signature bytes match"
              << std::endl;

    // Each verifier receives the OTHER implementation's output, including
    // malformed inputs. Do not rely on equality alone for cross-verification.
    const auto reject_both = [&](std::span<const Byte> msg,
                                 std::span<const Byte> old_sig,
                                 std::span<const Byte> new_sig,
                                 std::span<const Byte> key)
    {
        require(!Scheme::verify(msg, old_sig, key), "Scheme accepted invalid legacy input");
        require(!hypericum::verify(msg, new_sig, key), "Legacy accepted invalid Scheme input");
    };
    for (const auto offset : {std::size_t{0}, std::size_t{32}, std::size_t{36},
                             std::size_t{68}, std::size_t{36 + fors_signature_bytes},
                             std::size_t{36 + fors_signature_bytes + 2048},
                             std::size_t{36 + fors_signature_bytes + 2052}, signature_bytes - 1})
    {
        auto bad_legacy = *legacy_sig;
        auto bad_scheme = *scheme_sig;
        bad_legacy[offset] ^= 1;
        bad_scheme[offset] ^= 1;
        reject_both(message, bad_legacy, bad_scheme, legacy_keys.public_key);
    }
    auto wrong_message = message;
    wrong_message.push_back(0x42);
    reject_both(wrong_message, *legacy_sig, *scheme_sig, legacy_keys.public_key);
    for (const auto offset : {0u, 32u})
    {
        auto wrong_key = legacy_keys.public_key;
        wrong_key[offset] ^= 1;
        reject_both(message, *legacy_sig, *scheme_sig, wrong_key);
    }
    reject_both(message, std::span(*legacy_sig).first(signature_bytes - 1),
                std::span(*scheme_sig).first(signature_bytes - 1), legacy_keys.public_key);
    std::vector<Byte> long_legacy(legacy_sig->begin(), legacy_sig->end());
    std::vector<Byte> long_scheme(scheme_sig->begin(), scheme_sig->end());
    long_legacy.push_back(0);
    long_scheme.push_back(0);
    reject_both(message, long_legacy, long_scheme, legacy_keys.public_key);

    std::vector<Byte> attached_legacy(legacy_sig->begin(), legacy_sig->end());
    attached_legacy.insert(attached_legacy.end(), message.begin(), message.end());
    std::vector<Byte> attached_scheme(scheme_sig->begin(), scheme_sig->end());
    attached_scheme.insert(attached_scheme.end(), message.begin(), message.end());
    const auto opened_scheme = Scheme::open_signed(attached_legacy, scheme_keys.public_key);
    const auto opened_legacy = hypericum::open_signed(attached_scheme, legacy_keys.public_key);
    require(opened_scheme && *opened_scheme == message, "Scheme failed to open legacy signature");
    require(opened_legacy && *opened_legacy == message, "Legacy failed to open Scheme signature");
    std::cout << "case " << trial << ": cross-opening and rejection tests OK, "
              << std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count()
              << " s" << std::endl;
}

int main()
{
    try
    {
        static_assert(Scheme::signature_bytes == hypericum::signature_bytes);
        crosscheck(0, 0);
        crosscheck(1, 33);
        crosscheck(2, 1025);
        std::cout << "All legacy/Scheme cross-checks passed" << std::endl;
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}