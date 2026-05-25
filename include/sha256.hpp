#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

class Sha256 {
public:
    Sha256() = default;

    void update(std::string_view data) {
        update_bytes(std::as_bytes(std::span{data.data(), data.size()}));
    }

    [[nodiscard]] std::array<std::uint8_t, 32> digest() && {
        const std::uint64_t bit_length = total_size_ * 8U;

        buffer_[buffer_size_++] = 0x80U;

        if (buffer_size_ > 56U) {
            while (buffer_size_ < BlockSize) {
                buffer_[buffer_size_++] = 0U;
            }
            transform(buffer_);
            buffer_size_ = 0U;
        }

        while (buffer_size_ < 56U) {
            buffer_[buffer_size_++] = 0U;
        }

        for (int i = 7; i >= 0; --i) {
            buffer_[buffer_size_++] = static_cast<std::uint8_t>((bit_length >> (i * 8)) & 0xffU);
        }

        transform(buffer_);

        std::array<std::uint8_t, 32> result{};
        for (std::size_t i = 0; i < state_.size(); ++i) {
            result[i * 4U] = static_cast<std::uint8_t>((state_[i] >> 24U) & 0xffU);
            result[i * 4U + 1U] = static_cast<std::uint8_t>((state_[i] >> 16U) & 0xffU);
            result[i * 4U + 2U] = static_cast<std::uint8_t>((state_[i] >> 8U) & 0xffU);
            result[i * 4U + 3U] = static_cast<std::uint8_t>(state_[i] & 0xffU);
        }

        return result;
    }

private:
    static constexpr std::size_t BlockSize = 64U;

    static constexpr std::array<std::uint32_t, 64> K{
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    std::array<std::uint32_t, 8> state_{
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    std::array<std::uint8_t, BlockSize> buffer_{};
    std::size_t buffer_size_ = 0U;
    std::uint64_t total_size_ = 0U;

    static constexpr std::uint32_t rotr(std::uint32_t value, int shift) {
        return std::rotr(value, shift);
    }

    static constexpr std::uint32_t choose(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
        return (x & y) ^ (~x & z);
    }

    static constexpr std::uint32_t majority(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    static constexpr std::uint32_t big_sigma0(std::uint32_t x) {
        return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
    }

    static constexpr std::uint32_t big_sigma1(std::uint32_t x) {
        return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
    }

    static constexpr std::uint32_t small_sigma0(std::uint32_t x) {
        return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3U);
    }

    static constexpr std::uint32_t small_sigma1(std::uint32_t x) {
        return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10U);
    }

    void update_bytes(std::span<const std::byte> data) {
        total_size_ += static_cast<std::uint64_t>(data.size());

        for (const std::byte byte : data) {
            buffer_[buffer_size_++] = std::to_integer<std::uint8_t>(byte);
            if (buffer_size_ == BlockSize) {
                transform(buffer_);
                buffer_size_ = 0U;
            }
        }
    }

    void transform(const std::array<std::uint8_t, BlockSize>& block) {
        std::array<std::uint32_t, 64> words{};

        for (std::size_t i = 0; i < 16U; ++i) {
            const std::size_t offset = i * 4U;
            words[i] = (static_cast<std::uint32_t>(block[offset]) << 24U)
                | (static_cast<std::uint32_t>(block[offset + 1U]) << 16U)
                | (static_cast<std::uint32_t>(block[offset + 2U]) << 8U)
                | static_cast<std::uint32_t>(block[offset + 3U]);
        }

        for (std::size_t i = 16U; i < 64U; ++i) {
            words[i] = small_sigma1(words[i - 2U]) + words[i - 7U]
                + small_sigma0(words[i - 15U]) + words[i - 16U];
        }

        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];

        for (std::size_t i = 0; i < 64U; ++i) {
            const std::uint32_t temp1 = h + big_sigma1(e) + choose(e, f, g) + K[i] + words[i];
            const std::uint32_t temp2 = big_sigma0(a) + majority(a, b, c);

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }
};

[[nodiscard]] inline bool sha256_previous_current_passes(std::string_view previous, std::string_view current) {
    Sha256 sha;
    sha.update(previous);
    sha.update(current);
    const auto digest = std::move(sha).digest();
    return (digest.back() & 0x0fU) <= 0x07U;
}
