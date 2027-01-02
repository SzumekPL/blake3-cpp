#undef NDEBUG // keep asserts in Release builds
#include <blake3.hpp>

#include "test_vectors.hpp"

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <new>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <unordered_set>
#include <vector>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
#ifdef _WIN32
#include <windows.h> // LockFile
#endif

// The wrapper must give the same bytes as the C API, in all three modes and however the input is cut, and both must
// give what upstream's test vectors say. The C functions have no errors, so errors are only those of files, streams and
// text; for files errno of a raw fopen and fread is compared.
// Deliberate differences (fixes):
//  1. Output past 2^64 - 1 bytes throws std::out_of_range; C gives bytes that BLAKE3 does not define.
//  2. A NUL inside a context belongs to it; blake3_hasher_init_derive_key stops there.
//  3. A NUL inside a path is an error; fopen stops there and opens another file.
//  4. Hashes, keys and hashers have no state before their init, and hashers and keys are wiped when they die.
// With BLAKE3_TESTING (blake3_levels_test) everything runs once for every SIMD level of the processor.

namespace {

using blake3::Context;
using blake3::Hash;
using blake3::Hasher;
using blake3::Input;
using blake3::Key;
using blake3::KeyDeriver;
using Bytes = std::vector<std::uint8_t>;
using Stream = blake3::detail::Stream;

int compared = 0, refused = 0;

enum Mode { kHash, kKeyed, kDerive };
constexpr Mode kModes[] = {kHash, kKeyed, kDerive};

// The input of upstream's test vectors. A new vector of exactly n bytes, so that ASan sees a read past its end.
Bytes pattern(std::size_t n)
{
    Bytes b(n);
    for (std::size_t i = 0; i < n; ++i)
        b[i] = static_cast<std::uint8_t>(i % 251);
    return b;
}

Bytes unhex(std::string_view hex)
{
    Bytes b;
    for (std::size_t i = 0; i < hex.size(); i += 2)
        b.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
    return b;
}

Bytes bytes(const Hash& h) { return Bytes(h.begin(), h.end()); }
Bytes bytes(const Key& k) { return Bytes(k.bytes().begin(), k.bytes().end()); }

const Key& vectorKey()
{
    static const Key key = blake3::orThrow(Key::fromBytes(kVectorKey));
    return key;
}

// ---- Raw C ----

blake3_hasher cInit(Mode mode)
{
    blake3_hasher h;
    if (mode == kHash)
        blake3_hasher_init(&h);
    else if (mode == kKeyed)
        blake3_hasher_init_keyed(&h, reinterpret_cast<const std::uint8_t*>(kVectorKey));
    else
        blake3_hasher_init_derive_key(&h, kVectorContext);
    return h;
}

Bytes cOutput(const blake3_hasher& h, std::size_t size = BLAKE3_OUT_LEN, std::uint64_t offset = 0)
{
    Bytes out(size);
    blake3_hasher_finalize_seek(&h, offset, out.data(), out.size());
    return out;
}

Bytes cHash(Mode mode, const Bytes& in, std::size_t size = BLAKE3_OUT_LEN)
{
    blake3_hasher h = cInit(mode);
    blake3_hasher_update(&h, in.data(), in.size());
    return cOutput(h, size);
}

// ---- The wrapper, called the same way in all modes ----

template <class S>
Bytes output(const S& h, std::size_t size = BLAKE3_OUT_LEN, std::uint64_t offset = 0)
{
    Bytes out(size);
    h.finalizeInto(out, offset);
    ++compared;
    return out;
}

// Calls f with a new Hasher or KeyDeriver.
template <class F>
void with(Mode mode, F f)
{
    if (mode == kDerive)
        f(KeyDeriver(kVectorContext));
    else
        f(mode == kKeyed ? Hasher::keyed(vectorKey()) : Hasher());
}

Bytes oneCall(Mode mode, Input in)
{
    ++compared;
    if (mode == kHash)
        return bytes(blake3::hash(in));
    if (mode == kKeyed)
        return bytes(blake3::keyedHash(vectorKey(), in));
    const Key key = blake3::deriveKey(kVectorContext, in);
    return bytes(key);
}

// ---- Tests ----

void testVectors()
{
    for (const Vector& v : kVectors) {
        const Bytes in = pattern(v.length);
        for (const Mode mode : kModes) {
            const Bytes want = unhex(mode == kHash ? v.hash : mode == kKeyed ? v.keyedHash : v.deriveKey);
            const Bytes start(want.begin(), want.begin() + BLAKE3_OUT_LEN);
            assert(want.size() == 131 && cHash(mode, in, want.size()) == want);
            assert(oneCall(mode, in) == start);
            with(mode, [&](auto h) {
                h.update(in);
                assert(output(h, want.size()) == want && bytes(h.finalize()) == start);
            });
        }
    }
}

// Every length up to two chunks and a bit, in one piece.
void testLengths()
{
    for (std::size_t n = 0; n <= 2 * BLAKE3_CHUNK_LEN + 65; ++n)
        for (const Mode mode : kModes)
            assert(oneCall(mode, pattern(n)) == cHash(mode, pattern(n)));
}

void testPieces()
{
    // Cut in two: everywhere for short inputs, around every block, chunk and subtree limit for long ones.
    for (const std::size_t n : {1, 64, 65, 128, 1024, 1025, 2048, 2049, 3073, 4097, 16384, 31744, 65537}) {
        const Bytes in = pattern(n);
        for (const Mode mode : kModes) {
            const Bytes want = cHash(mode, in, 100);
            const std::size_t limit = n <= 4097 ? BLAKE3_BLOCK_LEN : BLAKE3_CHUNK_LEN;
            for (std::size_t cut = 0; cut <= n; ++cut) {
                const std::size_t off = cut % limit;
                if (n > 1025 && off > 1 && off < limit - 1)
                    continue;
                with(mode, [&](auto h) {
                    h.update({in.data(), cut});
                    h.update({in.data() + cut, n - cut});
                    assert(output(h, 100) == want);
                });
            }
        }
    }
    // Many pieces of one size, also with an empty one after each, and an output after each: it changes nothing.
    const Bytes in = pattern(40000);
    for (const std::size_t piece : {1, 7, 63, 64, 65, 1023, 1024, 1025, 2048, 3000, 4096, 16384, 16385})
        for (const Mode mode : kModes) {
            blake3_hasher c = cInit(mode);
            with(mode, [&](auto h) {
                for (std::size_t at = 0; at < in.size(); at += piece) {
                    const std::size_t n = piece < in.size() - at ? piece : in.size() - at;
                    h.update({in.data() + at, n});
                    h.update({});
                    blake3_hasher_update(&c, in.data() + at, n);
                    if (piece >= 63)
                        assert(output(h) == cOutput(c) && bytes(h.finalize()) == cOutput(c));
                }
                assert(output(h) == cHash(mode, in));
            });
        }
}

template <class F>
bool outOfRange(F f)
{
    ++refused;
    try {
        f();
    } catch (const std::out_of_range&) {
        return true;
    }
    return false;
}

void testOutput()
{
    for (const Mode mode : kModes)
        for (const std::size_t n : {0, 3, 1024, 5000})
            with(mode, [&](auto h) {
                const Bytes in = pattern(n);
                h.update(in);
                blake3_hasher c = cInit(mode);
                blake3_hasher_update(&c, in.data(), in.size());

                const Bytes all = cHash(mode, in, 1000);
                for (std::size_t offset = 0; offset < 200; ++offset)
                    for (std::size_t size = 0; size < 200; ++size) {
                        const auto from = all.begin() + static_cast<std::ptrdiff_t>(offset);
                        assert(output(h, size, offset) == Bytes(from, from + static_cast<std::ptrdiff_t>(size)));
                    }
                // 2^38: the block number no longer fits in 32 bits. 2^64 - 1: the end.
                const std::uint64_t end = UINT64_MAX;
                for (const std::uint64_t place : {std::uint64_t{1} << 32, std::uint64_t{1} << 38, end - 300})
                    for (std::uint64_t offset = place - 130; offset < place + 130; ++offset)
                        assert(output(h, 170, offset) == cOutput(c, 170, offset));
                for (std::size_t size = 0; size < 200; ++size) {
                    assert(output(h, size, end - size) == cOutput(c, size, end - size)); // to the very end
                    Bytes out(size + 1, 7);
                    assert(outOfRange([&] { h.finalizeInto(out, end - size); }));
                    assert(out == Bytes(size + 1, 7)); // nothing written
                }
                assert(output(h, 0, end).empty());
            });
}

void testCopies()
{
    const Bytes a = pattern(3000), b = pattern(777);
    Bytes ab = a;
    ab.insert(ab.end(), b.begin(), b.end());
    for (const Mode mode : kModes)
        with(mode, [&](auto h) {
            using H = decltype(h);
            const H fresh(h);
            h.update(a);
            H copy(h);
            copy.update(b); // does not touch h
            assert(output(h) == cHash(mode, a) && output(copy) == cHash(mode, ab));
            h = copy;
            { const H gone(std::move(copy)); } // a dead copy leaves the others alone
            assert(output(h) == cHash(mode, ab));
            const H& self = h;
            h = self;
            assert(output(h) == cHash(mode, ab));
            h = fresh; // start again
            assert(output(h) == cHash(mode, {}));
        });
    Hasher h = Hasher::keyed(vectorKey());
    h = Hasher(); // the key is gone
    assert(output(h) == cHash(kHash, {}));
}

// The whole object is zeros after its destructor, also in Release.
template <class T>
void assertWiped(const T& source)
{
    alignas(T) static unsigned char memory[sizeof(T)];
    std::memset(memory, 0xAA, sizeof memory);
    T* const object = new (memory) T(source);
    unsigned used = 0;
    for (const unsigned char x : memory)
        used |= x;
    assert(used != 0);
    object->~T();
    const volatile unsigned char* const left = memory; // volatile: a real look at the memory of a dead object
    for (std::size_t i = 0; i < sizeof memory; ++i)
        assert(left[i] == 0);
}

void testWiping()
{
    Hasher h = Hasher::keyed(vectorKey());
    KeyDeriver d(kVectorContext);
    h.update(pattern(70000));
    d.update(pattern(70000));
    assertWiped(h);
    assertWiped(d);
    assertWiped(vectorKey());
    assert(output(h) == cHash(kKeyed, pattern(70000))); // the sources of the copies live on

    Bytes secret = pattern(33);
    blake3::wipe(secret);
    assert(secret == Bytes(33));
    blake3::wipe({});
}

void testKey()
{
    for (std::size_t n = 0; n < 100; ++n) {
        const auto key = Key::fromBytes(pattern(n));
        assert(key.has_value() == (n == BLAKE3_KEY_LEN));
        if (key) {
            assert(bytes(*key) == pattern(n));
        } else {
            ++refused;
            assert(key.error().code == std::errc::invalid_argument && !key.error().message.empty());
        }
    }
    std::array<std::uint8_t, BLAKE3_KEY_LEN> array;
    std::memcpy(array.data(), kVectorKey, array.size());
    const Key key(array);
    assert(bytes(key) == bytes(vectorKey()));
    // Each of its 256 bits counts.
    const Bytes in = pattern(100);
    for (std::size_t bit = 0; bit < 256; ++bit) {
        auto other = array;
        other[bit / 8] = static_cast<std::uint8_t>(other[bit / 8] ^ (1 << bit % 8));
        blake3_hasher c;
        blake3_hasher_init_keyed(&c, other.data());
        blake3_hasher_update(&c, in.data(), in.size());
        const Hash h = blake3::keyedHash(Key(other), in);
        assert(bytes(h) == cOutput(c) && h != blake3::keyedHash(key, in));
    }
    // A derived key is a key: it goes straight into keyedHash.
    const Bytes derived = cHash(kDerive, in);
    blake3_hasher c;
    blake3_hasher_init_keyed(&c, derived.data());
    assert(bytes(blake3::keyedHash(blake3::deriveKey(kVectorContext, in), "")) == cOutput(c));

    // The modes and types do not mix.
    static_assert(!std::is_convertible_v<const Key&, Input> && !std::is_constructible_v<Input, const Key&>);
    const auto copied = Key::fromBytes(kVectorKey)->bytes(); // this key is gone and wiped after the line
    static_assert(std::is_same_v<decltype(copied), const std::array<std::uint8_t, 32>>); // no view of the dead key
    assert(std::memcmp(copied.data(), kVectorKey, copied.size()) == 0);
    static_assert(!std::is_constructible_v<Key, const Hash&> && !std::is_constructible_v<Hash, const Key&>);
    static_assert(!std::is_constructible_v<Key, const char (&)[33]> && !std::is_constructible_v<Key, Bytes>);
    static_assert(!std::is_constructible_v<Hasher, const Key&> && !std::is_constructible_v<Hasher, Context>);
    static_assert(!std::is_default_constructible_v<Key> && !std::is_default_constructible_v<KeyDeriver>);
    static_assert(!std::is_default_constructible_v<Hash>);
    static_assert(!std::is_assignable_v<Hasher&, const KeyDeriver&> && !std::is_assignable_v<KeyDeriver&, Hasher>);
    static_assert(!std::is_constructible_v<Stream, const Hasher&> && !std::is_destructible_v<Stream>);
}

void testContext()
{
    const Bytes in = pattern(10);
    blake3_hasher c;
    // A NUL inside belongs to the context.
    blake3_hasher_init_derive_key_raw(&c, "a\0b", 3);
    blake3_hasher_update(&c, in.data(), in.size());
    const Key whole = blake3::deriveKey("a\0b", in);
    assert(bytes(whole) == cOutput(c));
    blake3_hasher_init_derive_key(&c, "a\0b"); // C reads only "a"
    blake3_hasher_update(&c, in.data(), in.size());
    const Key cut = blake3::deriveKey("a", in);
    assert(bytes(cut) == cOutput(c) && bytes(cut) != bytes(whole));

    static constexpr char noNul[] = {'a', 'b'};
    static_assert(Context(noNul).text() == "ab" && Context("ab").text() == "ab");
    // Longer than a chunk.
    static constexpr char longText[3000] = {'x', 'y'};
    blake3_hasher_init_derive_key_raw(&c, longText, sizeof longText - 1);
    const Key fromLong = blake3::deriveKey(longText, {});
    assert(bytes(fromLong) == cOutput(c));

    // Only a constant, and not an empty one.
    static_assert(!std::is_constructible_v<Context, std::string> && !std::is_constructible_v<Context, std::string_view>);
    static_assert(!std::is_constructible_v<Context, const char*> && !std::is_constructible_v<Context, char*>);
    static_assert(!std::is_constructible_v<Context, char (&)[8]> && !std::is_constructible_v<Context, const char (&)[1]>);
    static_assert(std::is_convertible_v<const char (&)[8], Context> && !std::is_default_constructible_v<Context>);
}

void testHashValue()
{
    const Hash h = blake3::hash("abc");
    assert(bytes(h) == cHash(kHash, {'a', 'b', 'c'}));
    assert(h == blake3::hash("abc") && !(h != blake3::hash("abc")));
    std::array<std::uint8_t, BLAKE3_OUT_LEN> array;
    std::memcpy(array.data(), h.data(), array.size());
    assert(Hash(array) == h);
    std::unordered_set<Hash> set{h, blake3::hash("abd"), blake3::hash("abc")};
    assert(set.size() == 2 && set.count(h) == 1);
    for (std::size_t bit = 0; bit < 256; ++bit) {
        auto other = array;
        other[bit / 8] = static_cast<std::uint8_t>(other[bit / 8] ^ (1 << bit % 8));
        assert(Hash(other) != h && !(Hash(other) == h));
        set.insert(Hash(other));
    }
    assert(set.size() == 258);

    for (std::size_t n = 0; n < 100; ++n) {
        const auto r = Hash::fromBytes(pattern(n));
        assert(r.has_value() == (n == BLAKE3_OUT_LEN));
        if (r)
            assert(bytes(*r) == pattern(n));
        else
            assert(++refused && r.error().code == std::errc::invalid_argument && !r.error().message.empty());
    }

    // Hex
    const std::string hex = h.toHex();
    assert(hex == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85" && unhex(hex) == bytes(h));
    std::ostringstream printed;
    printed << std::hex << std::uppercase << h; // the state of the stream does not matter
    assert(printed.str() == hex);
    std::string big = hex;
    for (char& x : big)
        x = x >= 'a' ? static_cast<char>(x - 'a' + 'A') : x;
    assert(Hash::fromHex(hex) == h && Hash::fromHex(big) == h);
    const auto refuses = [](std::string_view text) {
        const auto r = Hash::fromHex(text);
        ++refused;
        return !r && r.error().code == std::errc::invalid_argument && !r.error().message.empty();
    };
    for (std::size_t n = 0; n < 130; ++n)
        assert(n == 64 || refuses(std::string(n, 'a')));
    for (std::size_t at = 0; at < 64; ++at)
        for (int x = 0; x < 256; ++x) {
            std::string text = hex;
            text[at] = static_cast<char>(x);
            const bool digit = (x >= '0' && x <= '9') || (x >= 'a' && x <= 'f') || (x >= 'A' && x <= 'F');
            if (digit)
                assert(bytes(blake3::orThrow(Hash::fromHex(text))) == unhex(text));
            else
                assert(refuses(text));
        }
    assert(refuses("0x" + hex) && refuses("0x" + hex.substr(2)) && refuses(hex + "\n") && refuses(hex.substr(1) + "\n"));
}

void testInput()
{
    const std::string text("a\0b", 3);
    const Bytes data(text.begin(), text.end());
    const Hash want = blake3::hash(data);
    assert(blake3::hash(text) == want && blake3::hash(std::string_view(text)) == want && blake3::hash("a\0b") == want);
    assert(blake3::hash({data.data(), data.size()}) == want && blake3::hash({data.begin(), data.end()}) == want);
    assert(blake3::hash(want) == blake3::hash(bytes(want))); // a hash of hashes
    assert(Input("a\0").size() == 2 && Input("").empty());   // only the last NUL goes
    // A char field of a constant object looks like a literal. It gives the same number of bytes whatever is in it, or
    // throws: else {"bob", "9900"} and {"bob\0009", "900"} would have the same keyed hash.
    struct Packet {
        char user[5];
    };
    const Packet padded{{'b', 'o', 'b', 0, 0}}, full{{'b', 'o', 'b', 0, '9'}};
    assert(Input(padded.user).size() == 4);
    ++refused;
    bool thrown = false;
    try {
        (void)blake3::hash(full.user);
    } catch (const std::invalid_argument&) {
        thrown = true;
    }
    assert(thrown);
    assert(blake3::hash(std::string_view(full.user, sizeof full.user)) == blake3::hash("bob\0" "9"));
    const Bytes none; // MSVC Debug: no look at the iterators of an empty vector
    assert(Input(none.begin(), none.end()).empty() && blake3::hash(none) == blake3::hash(""));
    static_assert(!std::is_constructible_v<Input, char*> && !std::is_constructible_v<Input, const char*> &&
                  !std::is_constructible_v<Input, std::nullptr_t> && !std::is_constructible_v<Input, char (&)[8]>);
    static_assert(!std::is_constructible_v<Input, std::vector<int>> && !std::is_constructible_v<Input, int> &&
                  !std::is_constructible_v<Input, std::filesystem::path>); // hash(path) would be the hash of a name
}

// Gives `size` bytes of pattern() in pieces of 100, then ends, fails or throws.
class Source : public std::streambuf {
public:
    Source(std::size_t size, bool fails) : data_(pattern(size)), fails_(fails) {}

protected:
    int_type underflow() override
    {
        if (at_ == data_.size()) {
            if (fails_)
                throw std::runtime_error("read error"); // what a stream buffer does; the stream makes badbit of it
            return traits_type::eof();
        }
        const std::size_t n = data_.size() - at_ < 100 ? data_.size() - at_ : 100;
        std::memcpy(piece_, data_.data() + at_, n);
        at_ += n;
        setg(piece_, piece_, piece_ + n);
        return traits_type::to_int_type(piece_[0]);
    }

private:
    Bytes data_;
    std::size_t at_ = 0;
    bool fails_;
    char piece_[100];
};

void testStreams()
{
    for (const std::size_t n : {0, 1, 65535, 65536, 65537, 200000})
        for (const Mode mode : {kHash, kKeyed}) {
            const Bytes in = pattern(n);
            Hasher h = mode == kKeyed ? Hasher::keyed(vectorKey()) : Hasher();
            std::istringstream text(std::string(in.begin(), in.end()));
            assert(h.updateFrom(text) && output(h) == cHash(mode, in));
            Source source(n, false);
            std::istream pieces(&source);
            pieces.exceptions(std::ios::failbit | std::ios::badbit); // the end is not a failure
            assert(h.updateFrom(pieces) && pieces.eof() && pieces);  // goes on after what is there
            Bytes twice = in;
            twice.insert(twice.end(), in.begin(), in.end());
            assert(output(h) == cHash(mode, twice));

            // A read error is an error, not the end, and the hasher stays as it was.
            Source bad(n, true);
            std::istream failing(&bad);
            const auto r = h.updateFrom(failing);
            ++refused;
            assert(!r && r.error().code == std::errc::io_error && !r.error().message.empty());
            assert(output(h) == cHash(mode, twice));
            // The same with a stream that throws.
            Source bad2(n, true);
            std::istream throwing(&bad2);
            throwing.exceptions(std::ios::failbit | std::ios::badbit);
            bool thrown = false;
            try {
                (void)h.updateFrom(throwing);
            } catch (const std::ios_base::failure&) {
                thrown = true;
            }
            assert(thrown && throwing.bad() && output(h) == cHash(mode, twice));
        }
    // From where the stream is, and at its end nothing.
    std::istringstream line("first\nsecond");
    std::string first;
    std::getline(line, first);
    Hasher h;
    assert(h.updateFrom(line) && h.finalize() == blake3::hash("second"));
    std::istringstream all("all");
    std::getline(all, first);
    assert(all.eof() && !all.fail() && h.updateFrom(all) && h.finalize() == blake3::hash("second"));
    // As with any read, what is tied to the stream is flushed first: a question before std::cin.
    struct Flushed : std::stringbuf {
        int count = 0;
        int sync() override { return ++count, 0; }
    } flushed;
    std::ostream question(&flushed);
    std::istringstream answer("yes");
    answer.tie(&question);
    assert(h.updateFrom(answer) && flushed.count > 0 && h.finalize() == blake3::hash("secondyes"));
    h = Hasher();
    h.update("second");
    // A file that did not open is not an empty one.
    std::ifstream missing("blake3-no-such-file");
    const auto r = h.updateFrom(missing);
    ++refused;
    assert(!r && r.error().code == std::errc::io_error && h.finalize() == blake3::hash("second"));
}

// Raw C stdio: 0, or errno of the function that failed.
int cReadErrno(const std::filesystem::path& path)
{
#ifdef _WIN32
    std::FILE* const f = _wfsopen(path.c_str(), L"rb", _SH_DENYNO);
#else
    std::FILE* const f = std::fopen(path.c_str(), "rb");
#endif
    if (!f)
        return errno;
    char buffer[4096];
    while (std::fread(buffer, 1, sizeof buffer, f) == sizeof buffer) {
    }
    const int e = std::ferror(f) ? errno : 0;
    std::fclose(f);
    return e;
}

void testFiles()
{
#ifdef BLAKE3_TESTING // two programs, perhaps at the same time
    const std::filesystem::path dir = "blake3-levels-test-files";
#else
    const std::filesystem::path dir = "blake3-test-files";
#endif
    std::filesystem::remove_all(dir);
    std::filesystem::create_directory(dir);
    const std::filesystem::path path = dir / L"za\u017C\u00F3\u0142\u0107 \u732B.bin";
    for (const std::size_t n : {0, 1, 65535, 65536, 65537, 200000}) {
        const Bytes in = pattern(n); // with \r\n, \n and Ctrl+Z, which text mode would change
        std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(in.data()), static_cast<std::streamsize>(n));
        errno = EDOM; // a stale one is not an error
        const auto h = blake3::hashFile(path);
        assert(h && bytes(*h) == cHash(kHash, in));
        Hasher keyed = Hasher::keyed(vectorKey());
        assert(keyed.updateFromFile(path) && output(keyed) == cHash(kKeyed, in));
        std::ifstream stream(path, std::ios::binary);
        Hasher s;
        assert(s.updateFrom(stream) && s.finalize() == *h);
    }

    const auto fails = [](const std::filesystem::path& p) {
        const int e = cReadErrno(p);
        errno = EDOM;
        const auto r = blake3::hashFile(p);
        ++refused;
        assert(e != 0 && !r && r.error().code == std::error_code(e, std::generic_category()));
        assert(r.error().message == r.error().code.message());
        Hasher h;
        h.update("before");
        assert(!h.updateFromFile(p) && h.finalize() == blake3::hash("before"));
        return r.error().code;
    };
    assert(fails(dir / "missing") == std::errc::no_such_file_or_directory);
    fails("");
    std::filesystem::path::string_type nul = path.native(); // an existing file, a NUL and more: not that file
    nul.push_back(0);
    nul.push_back('x');
    const auto other = blake3::hashFile(nul);
    assert(++refused && !other && other.error().code == std::errc::invalid_argument && cReadErrno(nul) == 0);
#ifdef _WIN32
    assert(fails(dir) == std::errc::permission_denied);
    // A file that opens but cannot be read to its end: another handle has locked a part.
    const HANDLE lock = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    assert(lock != INVALID_HANDLE_VALUE);
    for (const DWORD at : {0, 100000, 199999}) {
        assert(LockFile(lock, at, 0, 1, 0));
        fails(path);
        assert(UnlockFile(lock, at, 0, 1, 0));
    }
    CloseHandle(lock);
    assert(blake3::hashFile(path) == blake3::hash(pattern(200000)));
#else
    assert(fails(dir) == std::errc::is_a_directory);
#ifdef __linux__
    assert(fails("/proc/self/mem") == std::errc::io_error); // opens, but there is nothing at address 0
#endif
#endif
    std::filesystem::remove_all(dir);
}

void testOrThrow()
{
    const auto caught = [](auto result) {
        try {
            blake3::orThrow(std::move(result));
        } catch (const std::system_error& e) {
            return std::string(e.what());
        }
        return std::string();
    };
    const std::error_code missing = std::make_error_code(std::errc::no_such_file_or_directory);
    assert(caught(blake3::hashFile("blake3-no-such-file")) == std::system_error(missing).what());
    assert(caught(Hash::fromHex("")).find("64 hex digits") != std::string::npos);
    assert(caught(Hasher().updateFromFile("blake3-no-such-file")) == std::system_error(missing).what());
    assert(blake3::orThrow(Hash::fromHex(blake3::hash("").toHex())) == blake3::hash(""));
}

// Larger inputs and outputs than the vectors have, to compare the SIMD levels with each other.
Bytes sample()
{
    Bytes all;
    for (const std::size_t n : {17000, 130000, 262144, 262145, 1000003})
        for (const Mode mode : kModes)
            with(mode, [&](auto h) {
                const Bytes in = pattern(n);
                h.update({in.data(), 5000});
                h.update({in.data() + 5000, n - 5000});
                for (const std::uint64_t offset : {std::uint64_t{0}, (std::uint64_t{1} << 38) - 2000, UINT64_MAX - 5000}) {
                    const Bytes out = output(h, 5000, offset);
                    all.insert(all.end(), out.begin(), out.end());
                }
            });
    return all;
}

void testAll()
{
    testVectors();
    testLengths();
    testPieces();
    testOutput();
    testCopies();
    testWiping();
    testKey();
    testContext();
    testHashValue();
    testInput();
    testStreams();
    testFiles();
    testOrThrow();
}

} // namespace

#if defined(BLAKE3_TESTING) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86))
#define BLAKE3_LEVELS
// blake3_dispatch.c, compiled with BLAKE3_TESTING: the processor's features, and what the library believes they are.
extern "C" {
#ifdef _MSC_VER
extern long g_cpu_features;
#else
extern int g_cpu_features;
#endif
int get_cpu_features(void);
std::size_t blake3_simd_degree(void);
}
#endif

int main()
{
#ifdef _MSC_VER // a failed assert prints and exits instead of opening a dialog
    _set_error_mode(_OUT_TO_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
#ifdef BLAKE3_LEVELS
    // The bits of enum cpu_feature: SSE2 1, SSSE3 2, SSE41 4, AVX 8, AVX2 16, AVX512F 32, AVX512VL 64.
    const struct {
        const char* name;
        int features;
        std::size_t degree;
    } levels[] = {{"portable", 0, 1}, {"SSE2", 1, 4}, {"SSE4.1", 7, 4}, {"AVX2", 31, 8}, {"AVX-512", 127, 16}};
    const int have = get_cpu_features();
    Bytes portable;
    for (const auto& level : levels) {
        if ((have & level.features) != level.features) {
            std::printf("%s: not on this processor\n", level.name);
            continue;
        }
        g_cpu_features = level.features;
        if (blake3_simd_degree() != level.degree) {
            std::printf("%s: not in this build\n", level.name); // BLAKE3_SIMD_TYPE=none
            continue;
        }
        testAll();
        if (portable.empty())
            portable = sample();
        else
            assert(sample() == portable);
        std::printf("%s: OK\n", level.name);
    }
#else
    testAll();
    assert(!sample().empty());
#endif
    std::printf("OK: %d results of the wrapper compared, %d inputs refused\n", compared, refused);
}
