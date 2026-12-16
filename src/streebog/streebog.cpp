#include "streebog.hpp"
#include "constants.hpp"
#include <algorithm>
#include <stdexcept>
namespace hypericum
{
    namespace
    {
        using Block = Digest512;
        Block xored(const Block &x, const Block &y)
        {
            Block z{};
            for (std::size_t i = 0; i < 64; ++i)
                z[i] = x[i] ^ y[i];
            return z;
        }
        // S then transpose P then binary matrix L. Internal integers are little-endian.
        Block lps(const Block &in)
        {
            Block out{};
            for (std::size_t col = 0; col < 8; ++col)
            {
                std::uint64_t v = 0;
                for (std::size_t row = 0; row < 8; ++row)
                {
                    const auto b = detail::pi[in[row * 8 + col]];
                    for (unsigned bit = 0; bit < 8; ++bit)
                        if (b & (1u << bit))
                            v ^= detail::a[(7 - row) * 8 + 7 - bit];
                }
                for (unsigned j = 0; j < 8; ++j)
                    out[col * 8 + j] = static_cast<Byte>(v >> (8 * j));
            }
            return out;
        }
        void add(Block &x, const Block &y)
        {
            unsigned carry = 0;
            for (std::size_t i = 0; i < 64; ++i)
            {
                const unsigned v = x[i] + y[i] + carry;
                x[i] = static_cast<Byte>(v);
                carry = v >> 8;
            }
        }
        Block number(std::size_t n)
        {
            Block b{};
            for (std::size_t i = 0; i < sizeof(n); ++i)
            {
                b[i] = static_cast<Byte>(n);
                n >>= 8;
            }
            return b;
        }
        void compress(Block &h, const Block &n, const Block &m)
        {
            auto key = lps(xored(h, n));
            auto state = m;
            for (std::size_t round = 0; round < 12; ++round)
            {
                state = lps(xored(state, key));
                Block c{};
                for (std::size_t i = 0; i < 64; ++i)
                    c[i] = static_cast<Byte>(detail::c[round][i / 8] >> (8 * (i % 8)));
                key = lps(xored(key, c));
            }
            h = xored(xored(xored(state, key), h), m);
        }
    }
    Streebog::Streebog(Size size) : size_(size)
    {
        h_.fill(size == Size::bits256 ? 1 : 0);
    }
    void Streebog::block(const Digest512 &m)
    {
        compress(h_, count_, m);
        add(count_, number(512));
        add(sum_, m);
    }
    void Streebog::update(std::span<const Byte> data)
    {
        while (!data.empty())
        {
            const auto take = std::min(64 - used_, data.size());
            std::copy_n(data.begin(), take, buffer_.begin() + used_);
            used_ += take;
            data = data.subspan(take);
            if (used_ == 64)
            {
                block(buffer_);
                used_ = 0;
            }
        }
    }
    Digest512 Streebog::digest() const
    {
        auto copy = *this;
        std::fill(copy.buffer_.begin() + copy.used_, copy.buffer_.end(), Byte{0});
        copy.buffer_[copy.used_] = 1;
        compress(copy.h_, copy.count_, copy.buffer_);
        add(copy.count_, number(copy.used_ * 8));
        add(copy.sum_, copy.buffer_);
        compress(copy.h_, Block{}, copy.count_);
        compress(copy.h_, Block{}, copy.sum_);
        return copy.h_;
    }
    Digest256 Streebog::digest256() const
    {
        if (size_ != Size::bits256)
            throw std::logic_error("digest256 requires 256-bit mode");
        auto full = digest();
        Digest256 out{};
        std::copy_n(full.begin() + 32, 32, out.begin());
        return out;
    }
    Digest256 streebog256(std::span<const Byte> data)
    {
        Streebog h;
        h.update(data);
        return h.digest256();
    }
    Digest512 streebog512(std::span<const Byte> data)
    {
        Streebog h(Streebog::Size::bits512);
        h.update(data);
        return h.digest();
    }
}
