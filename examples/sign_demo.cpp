#include "hypericum.hpp"
#include <array>
#include <exception>
#include <iostream>

int main()
{
    // Change just this type to select any of the six parameter sets.
    using Scheme = hypericum::Hypericum<hypericum::Mode::b_256_64>;
    try
    {
        // Exactly five message bytes: no terminating NUL is signed.
        const std::array<hypericum::Byte, 5> message{'p', 'i', 's', 'u', 'n'};

        // Fixed seeds make stepping through the demo reproducible.
        // DEBUG ONLY: never use these predictable seeds for real keys.
        hypericum::Digest256 secret_seed{}, secret_prf{}, public_seed{};
        for (unsigned i = 0; i < 32; ++i)
        {
            secret_seed[i] = static_cast<hypericum::Byte>(i);
            secret_prf[i] = static_cast<hypericum::Byte>(32 + i);
            public_seed[i] = static_cast<hypericum::Byte>(64 + i);
        }

        std::cout << "Message: pisun (5 bytes)\nGenerating debug keys..." << std::endl;
        // Breakpoint 1: step into key generation.
        const auto keys = Scheme::generate_keypair(secret_seed, secret_prf, public_seed);

        std::cout << "Signing..." << std::endl;
        // Breakpoint 2: step into full detached signing.
        const auto signature = Scheme::sign(message, keys.secret_key);
        if (!signature)
        {
            std::cerr << "Signing failed: search exhausted.\n";
            return 1;
        }

        std::cout << "Signature: " << signature->size() << " bytes\nVerifying..." << std::endl;
        // Breakpoint 3: inspect message, signature and keys, then step into verify.
        const bool valid = Scheme::verify(message, *signature, keys.public_key);
        std::cout << "Verification: " << (valid ? "OK" : "FAILED") << std::endl;
        return valid ? 0 : 1;
    }
    catch (const std::exception &error)
    {
        std::cerr << "Error: " << error.what() << std::endl;
        return 1;
    }
}