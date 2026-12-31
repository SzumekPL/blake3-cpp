#ifdef _WIN32
#include <windows.h> // without NOMINMAX on purpose: its min/max macros must not break blake3.hpp
#endif
#include <blake3.hpp>

int main()
{
    // printf abc | b3sum
    const auto known = blake3::Hash::fromHex("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
    return known && blake3::hash("abc") == *known ? 0 : 1;
}
