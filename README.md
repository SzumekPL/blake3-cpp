<p align="center">
  <img width="541" src="docs/logo.svg" alt="blake3-cpp: fast hashes for modern C++">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-17%20%7C%2023-2563eb?style=flat-square" alt="C++17 and C++23">
  <img src="https://img.shields.io/badge/BLAKE3-1.8.9-38bdf8?style=flat-square" alt="BLAKE3 1.8.9">
  <img src="https://img.shields.io/badge/wrapper-one%20header-0ea5e9?style=flat-square" alt="the wrapper is one header">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3fb950?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-api">API</a> ·
  <a href="#-errors">Errors</a> ·
  <a href="#-differences-from-the-c-api">Differences from C</a>
</p>

<h1></h1>

<img align="right" width="50%" src="docs/typed.svg" alt="The same job: 18 lines in C, 5 with blake3-cpp">

**The BLAKE3 you know, without the pain of C.**

A small C++17/C++23 wrapper for [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) 1.8.9, a fast cryptographic hash function.

- **Easy:** one line to hash data or a file.
- **Safe:** a hash and a key are different types, `==` takes constant time, and keys are cleared from memory.
- **Clear:** file errors are values (`std::expected`), or exceptions with `blake3::orThrow`.
- **Small:** one header, C++17 or C++23.
- **Tested:** against the C library and the test vectors of the authors, on every SIMD level.

<br clear="right">

## 🚀 Quick start

### Step 1. Add it to your project

<details>
<summary><b>As a subfolder</b></summary>
<br>

```cmake
add_subdirectory(blake3-cpp)
target_link_libraries(my_app PRIVATE blake3_cpp::blake3_cpp)
```

</details>

<details>
<summary><b>As an installed package</b></summary>
<br>

First `cmake --install build --prefix <folder>`, then:

```cmake
find_package(blake3_cpp CONFIG REQUIRED) # with -DCMAKE_PREFIX_PATH=<folder>
target_link_libraries(my_app PRIVATE blake3_cpp::blake3_cpp)
```

The install puts `blake3.h`, the library and the two C++17 headers in `blake3_cpp` subfolders, so it does not overwrite the files of a system BLAKE3.

</details>

### Step 2. Use it

**This is not a function for storing passwords.** BLAKE3 is fast, so guessing passwords is fast too. For passwords use `hashPassword` (Argon2id) from [libsodium-cpp](https://github.com/SzumekPL/libsodium-cpp).

```cpp
#include <blake3.hpp>
#include <iostream>

int main()
{
    std::cout << blake3::hash("The cat sat") << '\n';

    blake3::Hasher h; // the same, part by part
    h.update("The ");
    h.update("cat sat");
    std::cout << (h.finalize() == blake3::hash("The cat sat") ? "the same" : "different") << '\n';

    const auto file = blake3::hashFile("data.bin"); // the same as b3sum prints
    if (!file) {
        std::cerr << "hashFile: " << file.error().message << '\n';
        return 1;
    }
    std::cout << *file << '\n';
}
```

With a key, so a signature that only somebody with the key can check (here with exceptions):

```cpp
// The master key: 32 random bytes, for example SecretKey::generate() from libsodium-cpp, kept outside the program.
const blake3::Key master = blake3::orThrow(blake3::Key::fromBytes(readMasterKey()));

// A separate key for each purpose. The context is a constant text in the program: a name, the date of this line and the purpose.
const blake3::Key cookies = blake3::deriveKey("shop.example 2026-12-27 12:00:00 session cookies v1", master.bytes());

const std::string cookie = "user=42;expires=1798761600";
const std::string signature = blake3::keyedHash(cookies, cookie).toHex(); // sent together with the cookie

// The check: == compares in constant time.
const auto received = blake3::Hash::fromHex(signature);
const bool genuine = received && *received == blake3::keyedHash(cookies, cookie);
```

## 🔑 Three modes

| Mode | What for | Result |
|---|---|---|
| `hash`, `Hasher()` | a checksum, an identifier of content, finding changes | `Hash` |
| `keyedHash`, `Hasher::keyed(key)` | a proof that the data comes from somebody who knows the key (MAC): cookie, webhook, message, file. It replaces HMAC. It does not encrypt the data | `Hash` |
| `deriveKey`, `KeyDeriver(context)` | new keys from one master key, one for each purpose | `Key` |

The same data gives a different result in each mode. The types make sure that you do not mix the modes: `Hasher` does not take a key in the constructor, `KeyDeriver` gives a `Key` and not a `Hash`, and you cannot assign one to the other.

**The context** must be a constant of the program, different for each purpose, and never user data, a salt or an identifier (the BLAKE3 authors require this). So a `Context` can only be made from a string literal or a constant array, and since C++20 the compiler rejects everything that is not a constant. Put the part that changes, for example a user number, in the material:

```cpp
blake3::KeyDeriver d("shop.example 2026-12-27 12:05:00 per-user key v1");
d.update(master.bytes());
d.update("user 42");
const blake3::Key userKey = d.finalize();
```

`update` does not mark borders: `"ab"` and `"c"` are the same as `"a"` and `"bc"`. When you join several fields of different length, add their lengths.

## 📖 API

Everything is in the namespace `blake3`. `Result<T>` is `std::expected<T, blake3::Error>`.

| Function | What it does |
|---|---|
| `hash(data)` | a `Hash` of data in memory |
| `keyedHash(key, data)` | the same with a key |
| `deriveKey(context, material)` | a `Key` from another key |
| `hashFile(path)` | a `Result<Hash>` of a whole file |
| `Hasher()`, `Hasher::keyed(key)`, `KeyDeriver(context)` | data part by part; a copy continues from the same place |
| `.update(data)` | the next part |
| `.finalize()` | the result for what you gave so far; you can give more after it |
| `.finalizeInto(out, offset = 0)` | a result of any length, from any place, into the given memory |
| `Hasher::updateFromFile(path)`, `Hasher::updateFrom(stream)` | a whole file, or a `std::istream` to its end, `Result<void>` |
| `Hash` | 32 bytes: `==` in constant time, `toHex()`, `fromHex(text)`, `fromBytes(data)`, `<<`, `std::hash` |
| `Key` | 32 secret bytes: `Key(array)`, `fromBytes(data)`, `bytes()`; cleared in the destructor |
| `wipe(bytes)` | clears your copy of secret bytes in a way that the compiler does not remove |

The input can be any `std::string`, `std::string_view`, string literal, or a `std::vector`, `std::array` or `span` of bytes (`std::uint8_t`), without a cast, and also a `Hash`. A plain `char*` pointer does not compile, because it does not say how much data there is: use `std::string_view(p, n)`. A `Key` does not compile either: write `key.bytes()`. Give a struct field `char field[16]` as `std::string_view(p.field, sizeof p.field)`. For the compiler a plain `p.field` of a constant object looks like a string literal: the NUL at the end is skipped, and without it you get `std::invalid_argument`.

The first 32 bytes from `finalizeInto` are exactly `finalize()`. A longer result is handy (for example two keys at once), but it is not safer, and a result shorter than 32 bytes is weaker.

To start again: `h = blake3::Hasher();`, or copy a fresh object. Do not change one object from two threads at the same time.

## 🚨 Errors

Hashing cannot fail, so these functions return a normal value. Only these have a `Result`:

| Code | When |
|---|---|
| `std::errc::invalid_argument` | `fromHex`: not 64 hexadecimal digits; `fromBytes`: not 32 bytes; `hashFile`, `updateFromFile`: a NUL character in the path |
| `std::errc::io_error` | `updateFrom`: the stream failed, also before the call (the file did not open) |
| `errno` from opening and reading | `hashFile`, `updateFromFile`, for example `std::errc::no_such_file_or_directory` |

After an error of a file or a stream the `Hasher` is the same as before the call. `finalizeInto` past the end of the result (2^64 − 1 bytes) throws `std::out_of_range`. Functions that read files and streams can also throw `std::bad_alloc`.

## 🧹 What stays in memory

`Key`, `Hasher` and `KeyDeriver` clear themselves in the destructor, each copy separately. These stay:

- Your own copies: the bytes from which the key was made, `auto k = key.bytes()`, and what `finalizeInto` wrote. Use `blake3::wipe`.
- Working copies on the stack and in registers of the C functions: BLAKE3 does not clear them, and the wrapper cannot reach them.
- 64 KiB of buffer after reading a file or a stream.
- Memory pages that the system wrote to a swap file or a crash dump.

## 🔍 Differences from the C API

These differences from C are there on purpose:

<details>
<summary><b>Show all 5 differences</b></summary>
<br>

1. There is no object before initialization, and no three `init` functions to choose from.
2. A key is a type with 32 bytes; in C it is a plain pointer, and a too short array is read past its end.
3. `==` compares hashes in constant time, not `memcmp`.
4. A NUL character inside a context belongs to it. `blake3_hasher_init_derive_key` stops there. An empty context does not compile.
5. A result past byte 2^64 − 1 is an exception. C returns bytes that BLAKE3 does not define.

</details>

## 🔧 For developers

<details>
<summary><b>Build and test</b></summary>
<br>

You need CMake 3.24 or newer, a C++17 compiler (MSVC 2022, GCC, Clang) and Git. CMake downloads BLAKE3 (git, the release tag from the first `GIT_TAG` in `CMakeLists.txt`) and builds only the static library, without oneTBB. It also downloads two headers that replace missing types in C++17: [tl::expected](https://github.com/TartanLlama/expected) v1.3.1 and [span-lite](https://github.com/martinmoene/span-lite) v0.11.0. C++23 does not use them.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
```

```powershell
cmake --build build --config Release
```

```powershell
ctest --test-dir build -C Release --output-on-failure
```

BLAKE3 chooses the SIMD code: on x86-64 it is assembler (SSE2, SSE4.1, AVX2, AVX-512, chosen by the processor while the program runs), on 32-bit x86 compiler built-in functions, on ARM64 NEON. `-DBLAKE3_SIMD_TYPE=none` gives only the portable C code.

The test compares the wrapper with the raw C API and with `test_vectors.json` from the authors. `blake3_levels_test` repeats everything on each SIMD level that the processor has, and compares the levels with each other.

</details>

<details>
<summary><b>CI</b></summary>
<br>

- **CI** (`.github/workflows/ci.yml`) builds the project and runs the tests on every push to `main` and every PR: GCC and Clang on Ubuntu, MSVC on Windows, in Debug and Release (C++23), GCC in C++17, and GCC with ASan and UBSan (leaks, double free, access outside a buffer, undefined behavior). After the tests it installs the package and builds `test/consumer` with `find_package`, like another project would.
- **Upstream** (`.github/workflows/upstream.yml`) checks every Monday if there is a newer BLAKE3 release tag. If yes, it updates the first `GIT_TAG`, builds, runs the tests and opens an issue `Upstream <tag>: tests passed/failed` with the result and a ready change for `CMakeLists.txt` (one issue for each release). You can also start it by hand (Actions → Upstream → Run workflow).

</details>

## 🚧 Limits

- One thread: without oneTBB and without mapping files in memory.
- There is no key generator, because BLAKE3 has no random numbers. Take 32 bytes from the system or from libsodium-cpp.
- `std::ifstream` can show a read error as a normal end of file (MSVC does this), and `updateFrom` does not see it. For files use `hashFile` or `updateFromFile`: they report the error. A file given as a stream must be opened with `std::ios::binary`.
- Comparing in constant time and clearing memory protect as much as the language allows. No test measures the time.

## 📄 License

For BLAKE3 you can choose CC0 1.0, Apache 2.0 or Apache 2.0 with LLVM exceptions, and it is linked statically here. The wrapper itself uses the MIT license (file `LICENSE`). The two C++17 headers installed with the package have their own licenses: tl::expected CC0, span-lite Boost Software License 1.0.

---

🤖 AI model used: Claude Opus 5.6 eXtra
