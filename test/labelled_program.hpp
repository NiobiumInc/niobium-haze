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
// What the tests of a labelled program share: its device configuration, its residues, and the
// files it wrote.
#pragma once

#include "integration_helpers.hpp"
#include "math/math-hal.h"
#include "math/nbtheory.h"

#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <filesystem>
#include <haze/haze.h>
#include <haze/haze_types.h>
#include <haze/replay_bridge.h>
#include <string>
#include <vector>

namespace haze::test::labelled {

namespace fs = std::filesystem;
using mrp2::kBase;
using mrp2::kRingDim;

inline uint64_t minimal_root(uint64_t q) {
    return lbcrypto::RootOfUnity<NativeInteger>(2 * kRingDim, NativeInteger(q)).ConvertToInt();
}

// Another primitive root than the minimal one: its cube, an odd power.
inline uint64_t other_root(uint64_t q) {
    const auto mul_mod = [q](uint64_t a, uint64_t b) {
        return static_cast<uint64_t>(static_cast<__uint128_t>(a) * b % q);
    };
    const uint64_t r = minimal_root(q);
    return mul_mod(mul_mod(r, r), r);
}

// Resets and configures `name` over kBase, with `roots` as the caller's NTT roots when given.
inline fs::path configure(const std::string &name, const std::vector<uint64_t> *roots = nullptr) {
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    const fs::path dir{name};
    fs::remove_all(dir);
    const hazeFheParams fhe = {.ring_dim = kRingDim,
                               .moduli = kBase.data(),
                               .moduli_count = kBase.size(),
                               .twiddle_generators = roots == nullptr ? nullptr : roots->data(),
                               .twiddle_count = roots == nullptr ? 0 : roots->size()};
    const hazeReplayConfig replay = {
        .target = "FUNC_SIM", .program_name = name.c_str(), .reduced_noise = 1};
    REQUIRE(hazeConfigureDevice(&fhe, &replay) == HAZE_SUCCESS);
    REQUIRE(hazeReplayBridgeInitCryptoContext(kRingDim, kBase[0]) == HAZE_SUCCESS);
    return dir;
}

inline std::vector<std::vector<uint64_t>> residues(uint64_t seed) {
    std::vector<std::vector<uint64_t>> out;
    out.reserve(kBase.size());
    for (const uint64_t q : kBase)
        out.push_back(haze::test::make_residue(q, seed, kRingDim));
    return out;
}

// The program's file with `extension`, or an empty path if it wrote none.
inline fs::path written(const fs::path &dir, const std::string &extension) {
    const auto entries = fs::directory_iterator(dir);
    const auto it = std::ranges::find_if(
        entries, [&](const fs::directory_entry &e) { return e.path().extension() == extension; });
    return it == fs::directory_iterator() ? fs::path() : it->path();
}

} // namespace haze::test::labelled
