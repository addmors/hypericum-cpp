#ifdef _WIN32
#define _CRT_RAND_S
#endif
#include <cstdlib>
#include "hypericum.hpp"
#include <fstream>
#include <stdexcept>
namespace hypericum
{
    std::array<Digest256, 3> detail::random_seeds()
    {
        std::array<Byte, 96> entropy{};
#ifdef _WIN32
        // MSVC rand_s is backed by the OS cryptographic RNG, not rand()/srand().
        for (std::size_t i = 0; i < entropy.size(); i += sizeof(unsigned))
        {
            unsigned value = 0;
            if (rand_s(&value) != 0)
                throw std::runtime_error("OS entropy failure");
            for (std::size_t j = 0; j < sizeof(value) && i + j < entropy.size(); ++j)
                entropy[i + j] = static_cast<Byte>(value >> (8 * j));
        }
#else
        std::ifstream random("/dev/urandom", std::ios::binary);
        if (!random.read(reinterpret_cast<char *>(entropy.data()), entropy.size()))
            throw std::runtime_error("OS entropy failure");
#endif
        Digest256 secret{}, prf_seed{}, public_seed{};
        for (std::size_t i = 0; i < 32; ++i)
        {
            secret[i] = entropy[i];
            prf_seed[i] = entropy[32 + i];
            public_seed[i] = entropy[64 + i];
        }
        return {secret, prf_seed, public_seed};
    }
    KeyPair generate_keypair()
    {
        const auto seeds = detail::random_seeds();
        return generate_keypair(seeds[0], seeds[1], seeds[2]);
    }
}
