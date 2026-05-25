#include "sha256.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

    using Counter = std::unordered_map<std::string, std::uint64_t>;

    struct TextBlock {
        std::size_t begin = 0U;
        std::size_t end = 0U;
    };

    struct Options {
        std::filesystem::path input_path;
        std::filesystem::path output_path;
        std::size_t thread_count = std::thread::hardware_concurrency();
    };

    [[nodiscard]] bool is_word_character(char value) {
        const auto byte = static_cast<unsigned char>(value);

        // Keep UTF-8 bytes inside words and split only on ASCII separators.
        return byte >= 128U || std::isalnum(byte) != 0 || value == '_' || value == '-';
    }

    [[nodiscard]] std::size_t next_word_start(const std::string& text, std::size_t position) {
        while (position < text.size() && is_word_character(text[position])) {
            ++position;
        }
        while (position < text.size() && !is_word_character(text[position])) {
            ++position;
        }
        return position;
    }

    [[nodiscard]] std::string read_file(const std::filesystem::path& path) {
        std::ifstream input(path, std::ios::binary);
        if (!input) {
            throw std::runtime_error("Cannot open input file: " + path.string());
        }

        input.seekg(0, std::ios::end);
        const auto size = input.tellg();
        input.seekg(0, std::ios::beg);

        std::string content;
        if (size > 0) {
            content.resize(static_cast<std::size_t>(size));
            input.read(content.data(), static_cast<std::streamsize>(content.size()));
        }

        if (!input && !input.eof()) {
            throw std::runtime_error("Cannot read input file: " + path.string());
        }

        return content;
    }

    [[nodiscard]] std::optional<std::string_view> previous_word_before(const std::string& text, std::size_t position) {
        while (position > 0U && !is_word_character(text[position - 1U])) {
            --position;
        }
        const std::size_t end = position;

        while (position > 0U && is_word_character(text[position - 1U])) {
            --position;
        }

        if (position == end) {
            return std::nullopt;
        }

        return std::string_view{text.data() + position, end - position};
    }

    [[nodiscard]] std::vector<TextBlock> split_text_blocks(const std::string& text, std::size_t requested_threads) {
        if (text.empty()) {
            return {};
        }

        const std::size_t hardware_threads = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
        const std::size_t thread_count = std::max<std::size_t>(
            1U,
            std::min(requested_threads == 0U ? hardware_threads : requested_threads, hardware_threads * 4U)
        );

        std::vector<std::size_t> starts;
        starts.reserve(thread_count + 1U);
        starts.push_back(next_word_start(text, 0U));

        for (std::size_t block = 1U; block < thread_count; ++block) {
            const std::size_t raw_position = text.size() * block / thread_count;
            const std::size_t aligned_position = next_word_start(text, raw_position);
            if (aligned_position < text.size() && aligned_position > starts.back()) {
                starts.push_back(aligned_position);
            }
        }

        starts.push_back(text.size());

        std::vector<TextBlock> blocks;
        blocks.reserve(starts.size() - 1U);
        for (std::size_t index = 0U; index + 1U < starts.size(); ++index) {
            if (starts[index] < starts[index + 1U]) {
                blocks.push_back(TextBlock{.begin = starts[index], .end = starts[index + 1U]});
            }
        }

        return blocks;
    }

    [[nodiscard]] Counter count_block(const std::string& text, TextBlock block) {
        Counter local_counts;
        local_counts.reserve((block.end - block.begin) / 12U + 1U);

        std::optional<std::string_view> previous = previous_word_before(text, block.begin);

        std::size_t position = block.begin;
        while (position < block.end) {
            while (position < block.end && !is_word_character(text[position])) {
                ++position;
            }

            const std::size_t start = position;
            while (position < block.end && is_word_character(text[position])) {
                ++position;
            }

            if (start < position) {
                const std::string_view current{text.data() + start, position - start};
                if (previous.has_value() && sha256_previous_current_passes(*previous, current)) {
                    ++local_counts[std::string(current)];
                }
                previous = current;
            }
        }

        return local_counts;
    }

    [[nodiscard]] Counter count_parallel(const std::string& text, std::size_t requested_threads) {
        Counter total_counts;
        const std::vector<TextBlock> blocks = split_text_blocks(text, requested_threads);
        if (blocks.empty()) {
            return total_counts;
        }

        std::vector<std::thread> workers;
        std::vector<Counter> partial_counts(blocks.size());
        workers.reserve(blocks.size());

        for (std::size_t worker = 0; worker < blocks.size(); ++worker) {
            workers.emplace_back([&text, &blocks, &partial_counts, worker] {
                partial_counts[worker] = count_block(text, blocks[worker]);
            });
        }

        for (auto& worker : workers) {
            worker.join();
        }

        std::size_t expected_keys = 0U;
        for (const auto& partial : partial_counts) {
            expected_keys += partial.size();
        }
        total_counts.reserve(expected_keys);

        for (auto& partial : partial_counts) {
            for (auto& [word, count] : partial) {
                total_counts[word] += count;
            }
        }

        return total_counts;
    }

    void write_result(const std::filesystem::path& path, const Counter& counts) {
        std::vector<std::pair<std::string_view, std::uint64_t>> sorted;
        sorted.reserve(counts.size());

        for (const auto& [word, count] : counts) {
            sorted.emplace_back(word, count);
        }

        std::ranges::sort(sorted, [](const auto& left, const auto& right) {
            if (left.second != right.second) {
                return left.second > right.second;
            }
            return left.first < right.first;
        });

        std::ofstream output(path, std::ios::binary);
        if (!output) {
            throw std::runtime_error("Cannot open output file: " + path.string());
        }

        for (const auto& [word, count] : sorted) {
            output << word << ": " << count << '\n';
        }
    }

    [[nodiscard]] std::size_t parse_thread_count(std::string_view value) {
        std::size_t result = 0U;
        const auto [ptr, error] = std::from_chars(value.data(), value.data() + value.size(), result);
        if (error != std::errc{} || ptr != value.data() + value.size()) {
            throw std::runtime_error("Thread count must be a positive integer");
        }
        return result;
    }

    [[nodiscard]] Options parse_options(int argc, char* argv[]) {
        if (argc == 1) {
            return Options{
                .input_path = "input.txt",
                .output_path = "output.txt",
            };
        }

        if (argc < 3 || argc > 4) {
            throw std::runtime_error(
                "Usage: sha256_word_frequency <input_file> <output_file> [threads]\n"
                "Or run without arguments to use input.txt and output.txt in the working directory."
            );
        }

        Options options{
            .input_path = argv[1],
            .output_path = argv[2],
        };

        if (argc == 4) {
            options.thread_count = parse_thread_count(argv[3]);
        }

        return options;
    }

}

int main(int argc, char* argv[]) {
    try {
        const auto start = std::chrono::system_clock::now();

        const Options options = parse_options(argc, argv);
        const std::string text = read_file(options.input_path);
        const Counter counts = count_parallel(text, options.thread_count);
        write_result(options.output_path, counts);

        const auto end = std::chrono::system_clock::now();
        const auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
        std::cout << "Time: " << diff << " milliseconds\n";

        std::cout << "Unique accepted words: " << counts.size() << '\n';
        std::cout << "Result saved to: " << options.output_path.string() << '\n';
        return 0;
    } catch (const std::exception& exception) {
        std::cerr << "Error: " << exception.what() << '\n';
        return 1;
    }
}
