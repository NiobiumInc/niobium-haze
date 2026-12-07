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
//
// The binding labels of an epoch (hazeLabelInput / hazeLabelOutput), by the name of the trace
// input or output each one names: big polynomial `big_poly` of the object `label`. A label
// follows its name, not an address: the trace input an upload tagged is read by the program for
// the whole epoch, whatever later happens at its addresses. EpochState sets the labels, hands
// them to the recorder at the finalize and clears them with the epoch, or before it when the
// caller drops them (hazeDropLabels).
#pragma once

#include "common/thread_safety.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace haze {

// A LEAF like OutputMetadataStore (lock order: common/thread_safety.hpp): its code never calls
// into epoch, allocator or backend. Every method but clear() can throw std::bad_alloc.
class BindingLabelStore {
  public:
    struct Label {
        std::string label;
        uint32_t big_poly = 0;
        bool output = false;
    };

    // Labels the trace input or output `name`, replacing what it had.
    void set(const std::string &name, Label label) HAZE_EXCLUDES(mutex_);
    [[nodiscard]] std::optional<Label> find(const std::string &name) const HAZE_EXCLUDES(mutex_);
    // The names labelled `label`, but `except`.
    [[nodiscard]] std::vector<std::string> names_of(std::string_view label,
                                                    const std::string &except) const
        HAZE_EXCLUDES(mutex_);
    // Every label, by name.
    [[nodiscard]] std::map<std::string, Label> all() const HAZE_EXCLUDES(mutex_);
    void clear() noexcept HAZE_EXCLUDES(mutex_);

    // Why `labels` cannot make one binding record, or nullopt: each object's big polynomials
    // must be 0 to n - 1, each named once.
    [[nodiscard]] static std::optional<std::string>
    incomplete(const std::map<std::string, Label> &labels);

  private:
    mutable HazeMutex mutex_;
    std::unordered_map<std::string, Label> by_name_ HAZE_GUARDED_BY(mutex_);
};

BindingLabelStore &binding_labels() noexcept;

} // namespace haze
