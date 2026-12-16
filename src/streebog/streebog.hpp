#pragma once
#include <array>
#include <cstdint>
#include <span>
namespace hypericum
{
    using Byte = std::uint8_t;
    using Digest256 = std::array<Byte, 32>;
    using Digest512 = std::array<Byte, 64>;
    // Input/output use conventional byte-stream order (reverse of RFC vector notation).
    class Streebog
    {
    public:
        enum class Size
        {
            bits256,
            bits512
        };
        explicit Streebog(Size size = Size::bits256);
        void update(std::span<const Byte> data);
        // Non-destructive finalization: update and repeated digest calls remain valid.
        Digest512 digest() const;
        Digest256 digest256() const;

    private:
        Size size_;
        Digest512 h_{}, count_{}, sum_{}, buffer_{};
        std::size_t used_ = 0;
        void block(const Digest512 &m);
    };
    Digest256 streebog256(std::span<const Byte> data);
    Digest512 streebog512(std::span<const Byte> data);
}
