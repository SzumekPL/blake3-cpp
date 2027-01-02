#pragma once
// C++17/C++23 wrapper for BLAKE3 1.8.9: a fast cryptographic hash of data in memory, in pieces, in a std::istream or
// in a file, the same with a secret key (a MAC), and keys derived from other keys. Not for storing passwords.
// Only reading files, streams and text can fail: then the error is a std::error_code.

#include <blake3.h>
#ifdef _WIN32
#include <share.h> // _SH_DENYNO
#endif

#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <istream>
#include <memory>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace blake3 {

struct Error {
    std::error_code code; // compare: e.code == std::errc::no_such_file_or_directory
    std::string message;  // code.message(), or a clearer text for the errors the wrapper itself finds
};

namespace shared {

// Zeros over secret bytes. A plain std::memset may be left out when nothing reads the memory afterwards; here the
// compiler cannot know which function it calls.
inline void wipe(void* p, std::size_t n) noexcept
{
    static void* (*const volatile set)(void*, int, std::size_t) = std::memset;
    set(p, 0, n);
}

} // namespace shared
} // namespace blake3

// C++23: std::expected and std::span. Older: the header-only tl::expected and span-lite (which
// itself uses std::span in C++20), fetched by CMake and installed next to this header.
// Each variant opens its own inline namespace, so a program mixing C++17 and C++23 targets gets
// distinct symbols instead of one inline function name with two different return types.
#if __has_include(<version>)
#include <version>
#endif
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#include <expected>
#include <span>
namespace blake3 { inline namespace cxx23 {
using std::expected;
using std::span;
using std::unexpected;
#else
#include <nonstd/span.hpp>
#include <tl/expected.hpp>
namespace blake3 { inline namespace cxx17 {
using nonstd::span;
using tl::expected;
using tl::unexpected;
#endif

template <class T>
using Result = expected<T, Error>;

// The exception API for every function: throws std::system_error(code, message).
template <class T>
T orThrow(Result<T> r)
{
    if (!r) {
        const Error& e = r.error();
        if (e.message == e.code.message())
            throw std::system_error(e.code); // what() would repeat the same text twice
        throw std::system_error(e.code, e.message);
    }
    if constexpr (!std::is_void_v<T>)
        return std::move(*r);
}

// What every function reads: a std::string, std::string_view or literal (without its NUL), a std::vector, std::array
// or span of std::uint8_t, or a Hash. Does not own the bytes: like a std::string_view, it is for parameters. A Key does
// not convert: for that write key.bytes().
class Input : public span<const std::uint8_t> {
    using Span = span<const std::uint8_t>;

public:
    Input() = default;

    template <class T, std::enable_if_t<std::is_convertible_v<const T&, Span>, int> = 0>
    Input(const T& data) : Span(data)
    {
    }

    // Not a char*: it may point to a buffer without a NUL. Say std::string_view(p) or std::string_view(p, n).
    template <class T, std::enable_if_t<!std::is_convertible_v<const T&, Span> &&
                                            std::is_convertible_v<const T&, std::string_view> &&
                                            !std::is_convertible_v<const T&, const char*>, int> = 0>
    Input(const T& text) : Input(std::string_view(text), 0)
    {
    }

    // So that f({ptr, size}) and f({first, last}) work as with a span. An empty range is not handed on:
    // span-lite dereferences its first iterator, which MSVC Debug refuses.
    template <class It, std::enable_if_t<std::is_constructible_v<Span, It, std::size_t>, int> = 0>
    Input(It first, std::size_t size) : Span(size == 0 ? Span() : Span(first, size))
    {
    }

    template <class It, class End, std::enable_if_t<!std::is_convertible_v<End, std::size_t> &&
                                                        std::is_constructible_v<Span, It, End>, int> = 0>
    Input(It first, End last) : Span(first == last ? Span() : Span(first, last))
    {
    }

    // A literal: all of it but for the NUL at its end; a NUL inside is data. A constant array looks just the same here,
    // so one without a NUL at its end throws std::invalid_argument. If it were taken whole, a char field[16] would give 15
    // or 16 bytes depending on what is in it, and a forger could move the border between two fields without changing
    // their keyed hash. For a field say std::string_view(field, sizeof field).
    template <std::size_t N>
    Input(const char (&text)[N]) : Input(std::string_view(text, N - 1), 0)
    {
        if (text[N - 1] != '\0')
            throw std::invalid_argument("blake3: a char array without a NUL at its end: say std::string_view(array, size)");
    }

    // A buffer, not text: say how much of it is data, std::string_view(buf, n).
    template <std::size_t N>
    Input(char (&)[N]) = delete;

private:
    Input(std::string_view s, int) : Span(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()) {}
};

// Zeros over the caller's own copy of a secret, such as the bytes a Key was made from.
inline void wipe(span<std::uint8_t> bytes) noexcept
{
    if (!bytes.empty())
        shared::wipe(bytes.data(), bytes.size());
}

namespace detail {

inline unexpected<Error> fail(std::errc e, const char* why)
{
    return unexpected<Error>(Error{std::make_error_code(e), why});
}
inline unexpected<Error> failErrno()
{
    const std::error_code e(errno != 0 ? errno : EIO, std::generic_category());
    return unexpected<Error>(Error{e, e.message()});
}

constexpr std::size_t kPiece = 64 * 1024; // how much of a file is read at a time: enough for the widest SIMD code

} // namespace detail

// The hash of some data: 32 bytes. Copy, compare, print and store it like a value.
class Hash {
public:
    static constexpr std::size_t size() noexcept { return BLAKE3_OUT_LEN; }

    explicit constexpr Hash(const std::array<std::uint8_t, BLAKE3_OUT_LEN>& bytes) noexcept : bytes_(bytes) {}

    // Errors: std::errc::invalid_argument (not 32 bytes).
    static Result<Hash> fromBytes(Input in)
    {
        if (in.size() != size())
            return detail::fail(std::errc::invalid_argument, "a hash has 32 bytes");
        std::array<std::uint8_t, BLAKE3_OUT_LEN> bytes;
        std::memcpy(bytes.data(), in.data(), size());
        return Hash(bytes);
    }

    // Exactly 64 digits, big or small letters. Errors: std::errc::invalid_argument.
    static Result<Hash> fromHex(std::string_view hex)
    {
        if (hex.size() != 2 * size())
            return detail::fail(std::errc::invalid_argument, "a hash has 64 hex digits");
        std::array<std::uint8_t, BLAKE3_OUT_LEN> bytes{};
        const char* p = hex.data();
        for (std::uint8_t& b : bytes) {
            const auto r = std::from_chars(p, p + 2, b, 16);
            p += 2;
            if (r.ec != std::errc() || r.ptr != p)
                return detail::fail(std::errc::invalid_argument, "not a hex digit in the hash");
        }
        return Hash(bytes);
    }

    // Small letters, as b3sum prints it.
    std::string toHex() const
    {
        std::string out;
        out.reserve(2 * size());
        for (const std::uint8_t b : bytes_) {
            out += "0123456789abcdef"[b >> 4];
            out += "0123456789abcdef"[b & 15];
        }
        return out;
    }

    const std::uint8_t* data() const noexcept { return bytes_.data(); }
    const std::uint8_t* begin() const noexcept { return data(); }
    const std::uint8_t* end() const noexcept { return data() + size(); }

    // Always looks at all the bytes: with a memcmp the time could tell a forger how much of a keyed hash is right.
    friend bool operator==(const Hash& a, const Hash& b) noexcept
    {
        volatile std::uint8_t different = 0;
        for (std::size_t i = 0; i < size(); ++i)
            different = static_cast<std::uint8_t>(different | (a.bytes_[i] ^ b.bytes_[i]));
        return different == 0;
    }
    friend bool operator!=(const Hash& a, const Hash& b) noexcept { return !(a == b); }

    friend std::ostream& operator<<(std::ostream& out, const Hash& h) { return out << h.toHex(); }

private:
    std::array<std::uint8_t, BLAKE3_OUT_LEN> bytes_;
};

// A secret key: exactly 32 bytes, which must be random or come from deriveKey, never a password. Every copy is wiped
// when it dies. It does not print, compare or convert to Input: bytes() is the only way out.
class Key {
public:
    static constexpr std::size_t size() noexcept { return BLAKE3_KEY_LEN; }

    // The caller's array stays as it is: wipe() it.
    explicit Key(const std::array<std::uint8_t, BLAKE3_KEY_LEN>& bytes) noexcept : bytes_(bytes) {}

    // A key saved before. The caller's bytes stay as they are: wipe() them.
    // Errors: std::errc::invalid_argument (not 32 bytes).
    static Result<Key> fromBytes(Input in)
    {
        if (in.size() != size())
            return detail::fail(std::errc::invalid_argument, "a key has 32 bytes");
        Key key;
        std::memcpy(key.bytes_.data(), in.data(), size());
        return key;
    }

    Key(const Key&) = default;
    Key& operator=(const Key&) = default;
    ~Key() { shared::wipe(bytes_.data(), size()); }

    // To save the key, or for the C API. Pass it straight on: `auto` makes a copy, which is yours to wipe(). An array and
    // not a span, so that `auto k = Key::fromBytes(b)->bytes()` is that copy, and not a view of a key already wiped.
    // A reference or span made from it is valid only as long as the key. Its == is not in constant time.
    const std::array<std::uint8_t, BLAKE3_KEY_LEN>& bytes() const& noexcept { return bytes_; }
    const std::array<std::uint8_t, BLAKE3_KEY_LEN>& bytes() const&& = delete;

private:
    friend class KeyDeriver;
    Key() = default;
    std::array<std::uint8_t, BLAKE3_KEY_LEN> bytes_;
};

// What a derived key is for. BLAKE3 is safe here only if this text is a constant of the program, different for every
// purpose: "[program] [date and time when you wrote this line] [purpose]", for example
// "example.com 2019-12-25 16:18:03 session tokens v1". Never user input, a salt or an identifier: they belong to the
// key material. So only a literal converts, and from C++20 on the compiler refuses all that is not a constant.
class Context {
public:
    template <std::size_t N, std::enable_if_t<(N > 1), int> = 0>
#ifdef __cpp_consteval
    consteval
#else
    constexpr
#endif
    Context(const char (&literal)[N]) noexcept : text_(literal, literal[N - 1] == '\0' ? N - 1 : N)
    {
    }
    template <std::size_t N>
    Context(char (&)[N]) = delete;

    constexpr std::string_view text() const noexcept { return text_; }

private:
    std::string_view text_;
};

namespace detail {

// What Hasher and KeyDeriver share. Holds data and keys, so it is wiped when it dies.
class Stream {
public:
    // The next piece of the input. The result does not depend on how the input was cut.
    void update(Input data) noexcept { blake3_hasher_update(&c_, data.data(), data.size()); }

    // Output of any length for the input so far; more input can follow. The first 32 bytes are what finalize() gives,
    // and a longer output only goes on from there: it is not safer. `offset` is where in the output to start.
    // Throws std::out_of_range past 2^64 - 1 bytes, where BLAKE3 ends; C would give bytes without a meaning.
    void finalizeInto(span<std::uint8_t> out, std::uint64_t offset = 0) const
    {
        if (out.size() > UINT64_MAX - offset)
            throw std::out_of_range("blake3: the output ends at 2^64 - 1 bytes");
        blake3_hasher_finalize_seek(&c_, offset, out.data(), out.size());
    }

protected:
    Stream() = default; // the class made from it calls one of the init functions of C
    Stream(const Stream&) = default;
    Stream& operator=(const Stream&) = default;
    ~Stream() { shared::wipe(&c_, sizeof c_); }

    blake3_hasher c_;
};

} // namespace detail

// Hashes data that comes in pieces. A plain value of about 2 KB: a copy goes on from the same place.
class Hasher : public detail::Stream {
public:
    Hasher() noexcept { blake3_hasher_init(&c_); }

    // Only who knows the key can make or check the hash. A different function than Hasher(), not a prefix of the data.
    [[nodiscard]] static Hasher keyed(const Key& key) noexcept
    {
        Hasher h;
        blake3_hasher_init_keyed(&h.c_, key.bytes().data());
        return h;
    }

    // Everything from here to the end of the stream; a file must be open in binary mode. After an error or an exception
    // this object is as before the call, but what was read from the stream is gone.
    // Errors: std::errc::io_error (the stream failed, also before the call: a file that did not open). A std::ifstream
    // may hide read errors, as MSVC's does, and then the data just looks shorter: for files take updateFromFile.
    [[nodiscard]] Result<void> updateFrom(std::istream& in)
    {
        if (!in)
            return detail::fail(std::errc::io_error, "the stream had failed before it was read");
        // read() calls the end a failure too, and `in` may be set to throw on failures: so read next to it.
        std::istream source(in.rdbuf());
        source.tie(in.tie());
        Hasher next(*this);
        std::vector<char> buffer(detail::kPiece);
        while (source) {
            source.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            next.update(std::string_view(buffer.data(), static_cast<std::size_t>(source.gcount())));
        }
        in.setstate(source.rdstate() & ~std::ios::failbit); // throws only what `in` is set to throw
        if (in.bad())
            return detail::fail(std::errc::io_error, "the stream failed while it was read");
        *this = next;
        return {};
    }

    // The whole file. After an error this object is as before the call. Errors: those of opening and reading a file,
    // such as std::errc::no_such_file_or_directory, permission_denied (on Windows also a folder), is_a_directory;
    // invalid_argument (a NUL in the path: C would stop there and read another file).
    [[nodiscard]] Result<void> updateFromFile(const std::filesystem::path& path)
    {
        if (path.native().find(std::filesystem::path::value_type()) != std::filesystem::path::string_type::npos)
            return detail::fail(std::errc::invalid_argument, "a NUL in the path");
        errno = 0;
#ifdef _WIN32
        std::FILE* const opened = _wfsopen(path.c_str(), L"rb", _SH_DENYNO);
#else
        std::FILE* const opened = std::fopen(path.c_str(), "rb");
#endif
        if (!opened)
            return detail::failErrno();
        struct Close {
            void operator()(std::FILE* f) const noexcept { std::fclose(f); }
        };
        const std::unique_ptr<std::FILE, Close> file(opened);

        Hasher next(*this);
        std::vector<std::uint8_t> buffer(detail::kPiece);
        std::size_t n = 0;
        do {
            n = std::fread(buffer.data(), 1, buffer.size(), file.get());
            next.update({buffer.data(), n});
        } while (n == buffer.size());
        if (std::ferror(file.get()))
            return detail::failErrno();
        *this = next;
        return {};
    }

    // The hash of everything so far. More data can follow.
    Hash finalize() const noexcept
    {
        std::array<std::uint8_t, BLAKE3_OUT_LEN> bytes;
        blake3_hasher_finalize(&c_, bytes.data(), bytes.size());
        return Hash(bytes);
    }
};

// Derives a key from key material that comes in pieces: another key, or random bytes and what the new key belongs to,
// but never a password. Bytes from finalizeInto() are secret too: wipe() them.
class KeyDeriver : public detail::Stream {
public:
    explicit KeyDeriver(Context context) noexcept
    {
        blake3_hasher_init_derive_key_raw(&c_, context.text().data(), context.text().size());
    }

    Key finalize() const noexcept
    {
        Key key;
        blake3_hasher_finalize(&c_, key.bytes_.data(), Key::size());
        return key;
    }
};

// ---- In one call ----

inline Hash hash(Input data) noexcept
{
    Hasher h;
    h.update(data);
    return h.finalize();
}

// Compare the result with ==, which takes constant time.
inline Hash keyedHash(const Key& key, Input data) noexcept
{
    Hasher h = Hasher::keyed(key);
    h.update(data);
    return h.finalize();
}

inline Key deriveKey(Context context, Input material) noexcept
{
    KeyDeriver d(context);
    d.update(material);
    return d.finalize();
}

// Errors: as Hasher::updateFromFile.
inline Result<Hash> hashFile(const std::filesystem::path& path)
{
    Hasher h;
    if (auto r = h.updateFromFile(path); !r)
        return unexpected<Error>(std::move(r.error()));
    return h.finalize();
}

}} // namespace blake3::cxx23 or blake3::cxx17

// For std::unordered_map and std::unordered_set.
template <>
struct std::hash<blake3::Hash> {
    std::size_t operator()(const blake3::Hash& h) const noexcept
    {
        std::size_t n; // every byte of a hash is as good as any other
        std::memcpy(&n, h.data(), sizeof n);
        return n;
    }
};
