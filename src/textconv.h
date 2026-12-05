#pragma once
// Shared UTF-8 <-> UTF-16 conversion. The single definition lives in
// exp_engine.cpp; other TUs declare it here instead of carrying private
// copies (v0.5.11 non-core refactor). CP_ACP decoding of child-process
// output is intentionally NOT shared (it is not UTF-8).
#include <string>

namespace linkhelm {
std::string ToUtf8(const std::wstring& w);
std::wstring FromUtf8(const std::string& s);
}
