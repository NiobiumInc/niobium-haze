// Copyright (C) 2026, All rights reserved by Niobium Microsystems.
// The contents of this file and all related materials provided herein (the
// "Product") may not be used except pursuant to a separate written
// agreement signed by a duly authorized officer of Niobium Microsystems,
// Inc. (a "License Agreement").
// Without limiting the foregoing, you may not, at any time or for any
// reason, directly or indirectly, in whole or in part: (i) copy, modify,
// or create derivative works of the Product; (ii) rent, lease, lend, sell,
// sublicense, assign, distribute, publish, transfer, or otherwise make
// available the Product; (iii) reverse engineer, disassemble, decompile,
// decode, or adapt the Product; or (iv) remove any proprietary notices
// from the Product.
#include "core/binding_labels.hpp"

#include "common/thread_safety.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace haze {

namespace {

// Why `polys`, the big polynomials named for `object`, are not 0 to n - 1 each once, or nullopt.
std::optional<std::string> gap_in(const std::string &object, std::vector<uint32_t> polys) {
    std::ranges::sort(polys);
    if (const auto twice = std::ranges::adjacent_find(polys); twice != polys.end())
        return object + " names big polynomial " + std::to_string(*twice) + " twice";
    const auto [named, expected] = std::ranges::mismatch(
        polys, std::views::iota(uint32_t{0}, static_cast<uint32_t>(polys.size())));
    if (named != polys.end())
        return object + " has no big polynomial " + std::to_string(*expected);
    return std::nullopt;
}

} // namespace

void BindingLabelStore::set(const std::string &name, Label label) {
    HazeLockGuard lock(mutex_);
    by_name_.insert_or_assign(name, std::move(label));
}

std::optional<BindingLabelStore::Label> BindingLabelStore::find(const std::string &name) const {
    HazeLockGuard lock(mutex_);
    if (const auto it = by_name_.find(name); it != by_name_.end())
        return it->second;
    return std::nullopt;
}

std::vector<std::string> BindingLabelStore::names_of(std::string_view label,
                                                     const std::string &except) const {
    HazeLockGuard lock(mutex_);
    std::vector<std::string> out;
    for (const auto &[name, l] : by_name_) {
        if (l.label == label && name != except)
            out.push_back(name);
    }
    return out;
}

std::map<std::string, BindingLabelStore::Label> BindingLabelStore::all() const {
    HazeLockGuard lock(mutex_);
    return {by_name_.begin(), by_name_.end()};
}

void BindingLabelStore::clear() noexcept {
    HazeLockGuard lock(mutex_);
    by_name_.clear();
}

std::optional<std::string>
BindingLabelStore::incomplete(const std::map<std::string, Label> &labels) {
    std::map<std::string, std::vector<uint32_t>> polys;
    for (const auto &[name, l] : labels)
        polys[l.label].push_back(l.big_poly);
    for (auto &[object, named] : polys) {
        if (auto why = gap_in(object, std::move(named)))
            return why;
    }
    return std::nullopt;
}

} // namespace haze
