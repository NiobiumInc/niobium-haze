// Copyright (C) 2026, All rights reserved by Niobium Microsystems.
//
// hazeSetOutputMetadata end to end: an output recorded under haze, described with the metadata
// OpenFHE gives the same result, and replayed, decrypts and decodes from the replayed ciphertext
// files alone. The owner contributes only its crypto context and secret key (through a Clone of
// one of its ciphertexts); the residues, scaling factor, scale degree, slots and level all come
// from serialized_probes/<name>.ct, one file per component.

#include "ciphertext-ser.h"
#include "integration_helpers.hpp"
#include "openfhe.h"
#include "ops.hpp"
#include "scheme/ckksrns/ckksrns-ser.h"

#include <catch2/catch_message.hpp>
#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <catch2/matchers/catch_matchers_floating_point.hpp>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <haze/haze.h>
#include <haze/haze_types.h>
#include <niobium/compiler.h>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace ops = haze::test::ops;
using CT = lbcrypto::Ciphertext<lbcrypto::DCRTPoly>;

const std::vector<double> kA = {1.1, 2.2, 3.3, 4.4, 5.5, 6.6, 7.7, 8.8};
const std::vector<double> kB = {0.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5};
constexpr double kK = 4.0;

// One recorded operation: the OpenFHE reference, the haze result, and the inputs it reads, which
// stay allocated until the flush.
struct Recorded {
    CT ref;
    ops::Ct out;
    std::vector<ops::Ct> inputs;
};

struct AddFlexibleAuto {
    static constexpr auto kTech = lbcrypto::FLEXIBLEAUTO;
    static constexpr std::uint32_t kDepth = 1;
    static constexpr char const *kName = "add, FLEXIBLEAUTO";
    static std::vector<double> want() {
        std::vector<double> sum(kA.size());
        for (std::size_t i = 0; i < kA.size(); ++i)
            sum[i] = kA[i] + kB[i];
        return sum;
    }
    static Recorded record(const ops::OpCtx &ctx) {
        auto ca = ctx.cc->Encrypt(ctx.keys.publicKey, ctx.cc->MakeCKKSPackedPlaintext(kA));
        auto cb = ctx.cc->Encrypt(ctx.keys.publicKey, ctx.cc->MakeCKKSPackedPlaintext(kB));
        auto ref = ctx.cc->EvalAdd(ca, cb);
        std::vector<ops::Ct> inputs;
        inputs.push_back(ops::h2d_ct(ctx, ca));
        inputs.push_back(ops::h2d_ct(ctx, cb));
        auto out = ops::add(ctx, inputs[0], inputs[1]);
        return {.ref = std::move(ref), .out = std::move(out), .inputs = std::move(inputs)};
    }
};

struct AddFixedManual : AddFlexibleAuto {
    static constexpr auto kTech = lbcrypto::FIXEDMANUAL;
    static constexpr char const *kName = "add, FIXEDMANUAL";
};

// ct x pt without a rescale: the result is at scale degree 2.
struct ScalarMultFixedManual {
    static constexpr auto kTech = lbcrypto::FIXEDMANUAL;
    static constexpr std::uint32_t kDepth = 2;
    static constexpr char const *kName = "scalar mult without rescale, FIXEDMANUAL";
    static std::vector<double> want() {
        std::vector<double> kx(kA.size());
        for (std::size_t i = 0; i < kA.size(); ++i)
            kx[i] = kK * kA[i];
        return kx;
    }
    static Recorded record(const ops::OpCtx &ctx) {
        auto pt_k = ctx.cc->MakeCKKSPackedPlaintext(std::vector<double>(kA.size(), kK));
        auto cx = ctx.cc->Encrypt(ctx.keys.publicKey, ctx.cc->MakeCKKSPackedPlaintext(kA));
        auto ref = ctx.cc->EvalMult(cx, pt_k);
        std::vector<ops::Ct> inputs;
        inputs.push_back(ops::h2d_ct(ctx, cx));
        auto out = ops::mult_scalar(ctx, inputs[0], pt_k);
        return {.ref = std::move(ref), .out = std::move(out), .inputs = std::move(inputs)};
    }
};

// The same product rescaled: back at scale degree 1, one tower fewer.
struct ScalarMultRescaledFixedManual : ScalarMultFixedManual {
    static constexpr char const *kName = "scalar mult then rescale, FIXEDMANUAL";
    static Recorded record(const ops::OpCtx &ctx) {
        auto pt_k = ctx.cc->MakeCKKSPackedPlaintext(std::vector<double>(kA.size(), kK));
        auto cx = ctx.cc->Encrypt(ctx.keys.publicKey, ctx.cc->MakeCKKSPackedPlaintext(kA));
        auto ref = ctx.cc->Rescale(ctx.cc->EvalMult(cx, pt_k));
        std::vector<ops::Ct> inputs;
        inputs.push_back(ops::h2d_ct(ctx, cx));
        inputs.push_back(ops::mult_scalar(ctx, inputs[0], pt_k));
        auto out = ops::rescale(ctx, inputs[1]);
        return {.ref = std::move(ref), .out = std::move(out), .inputs = std::move(inputs)};
    }
};

template <class P> ops::OpCtx make_ctx() {
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    return ops::make_ctx({.mode = P::kTech,
                          .mult_depth = P::kDepth,
                          .scaling_mod_size = 50,
                          .batch_size = 8,
                          .ring_dim = ops::RingDimChoice::OpenFHEDerives()});
}

// What OpenFHE's own result says it is decoded with.
hazeOutputMetadata metadata_of(const CT &ct) {
    return {.scaling_factor = ct->GetScalingFactor(),
            .noise_scale_deg = static_cast<std::uint32_t>(ct->GetNoiseScaleDeg()),
            .slots = static_cast<std::uint32_t>(ct->GetSlots())};
}

CT read_ct(const fs::path &path) {
    INFO("replayed ciphertext " << path);
    REQUIRE(fs::exists(path));
    CT ct;
    REQUIRE(lbcrypto::Serial::DeserializeFromFile(path.string(), ct, lbcrypto::SerType::BINARY));
    REQUIRE(ct != nullptr);
    REQUIRE(ct->GetElements().size() == 1);
    return ct;
}

// The replayed ciphertext of each component of `out`, which the flush wrote one file per output.
struct Replayed {
    CT c0;
    CT c1;
};

// Tags `rec.out`, describes both of its components with `metadata` (none when null), flushes, and
// reads back what the replay wrote for them.
Replayed replay(const Recorded &rec, const hazeOutputMetadata *metadata) {
    ops::tag_ct(rec.out);
    const std::string n0 = haze::test::output_group_name(rec.out.c0()[0]);
    const std::string n1 = haze::test::output_group_name(rec.out.c1()[0]);
    if (metadata != nullptr) {
        REQUIRE(hazeSetOutputMetadata(rec.out.c0()[0], metadata) == HAZE_SUCCESS);
        REQUIRE(hazeSetOutputMetadata(rec.out.c1()[0], metadata) == HAZE_SUCCESS);
    }
    REQUIRE(hazeFlush() == HAZE_SUCCESS);
    const fs::path probes = niobium::compiler().get_program_directory() / "serialized_probes";
    return {.c0 = read_ct(probes / (n0 + ".ct")), .c1 = read_ct(probes / (n1 + ".ct"))};
}

// The ciphertext the owner rebuilds from the replayed files: a Clone of one of its own
// ciphertexts for the crypto context and key, everything else overwritten from `r`.
CT owner_ciphertext(const ops::OpCtx &ctx, const CT &owner, const Replayed &r) {
    const auto residues = [](const CT &ct) {
        std::vector<std::vector<uint64_t>> rows;
        const auto &poly = ct->GetElements()[0];
        for (std::size_t t = 0; t < poly.GetNumOfElements(); ++t) {
            const auto &values = poly.GetElementAtIndex(static_cast<usint>(t)).GetValues();
            std::vector<uint64_t> row(values.GetLength());
            for (std::size_t i = 0; i < row.size(); ++i)
                row[i] = values[i].ConvertToInt<uint64_t>();
            rows.push_back(std::move(row));
        }
        return rows;
    };
    auto ct = owner->Clone();
    ops::inject_ct(ctx, {.c0 = residues(r.c0), .c1 = residues(r.c1)}, ct);
    ct->SetScalingFactor(r.c0->GetScalingFactor());
    ct->SetNoiseScaleDeg(r.c0->GetNoiseScaleDeg());
    ct->SetSlots(r.c0->GetSlots());
    ct->SetLevel(r.c0->GetLevel());
    return ct;
}

std::vector<double> decode(const ops::OpCtx &ctx, const CT &ct, std::size_t length) {
    // OpenFHE's CKKS decode divides by the slot count: with 0 the process dies of SIGFPE, which
    // would take the whole suite down instead of failing this case.
    REQUIRE(ct->GetSlots() != 0);
    lbcrypto::Plaintext pt;
    ctx.cc->Decrypt(ctx.keys.secretKey, ct, &pt);
    pt->SetLength(length);
    return pt->GetRealPackedValue();
}

} // namespace

TEMPLATE_TEST_CASE("output metadata e2e: the replayed output decodes from its own files",
                   "[integration][e2e]", AddFlexibleAuto, AddFixedManual, ScalarMultFixedManual,
                   ScalarMultRescaledFixedManual) {
    using P = TestType;
    INFO("case: " << P::kName);
    const auto ctx = make_ctx<P>();
    const Recorded rec = P::record(ctx);
    const hazeOutputMetadata metadata = metadata_of(rec.ref);
    const Replayed r = replay(rec, &metadata);

    for (const CT *c : {&r.c0, &r.c1}) {
        REQUIRE((*c)->GetScalingFactor() == metadata.scaling_factor);
        REQUIRE((*c)->GetNoiseScaleDeg() == metadata.noise_scale_deg);
        REQUIRE((*c)->GetSlots() == metadata.slots);
    }
    // The residues are OpenFHE's, so a failure below is the metadata's.
    for (std::size_t e = 0; e < 2; ++e) {
        const auto &got = (e == 0 ? r.c0 : r.c1)->GetElements()[0];
        const auto &want = rec.ref->GetElements()[e];
        REQUIRE(got.GetNumOfElements() == want.GetNumOfElements());
        for (std::size_t t = 0; t < want.GetNumOfElements(); ++t) {
            INFO("element " << e << " tower " << t);
            REQUIRE(got.GetElementAtIndex(static_cast<usint>(t)).GetValues() ==
                    want.GetElementAtIndex(static_cast<usint>(t)).GetValues());
        }
    }

    const auto want = P::want();
    const auto got = decode(ctx, owner_ciphertext(ctx, rec.ref, r), want.size());
    for (std::size_t i = 0; i < want.size(); ++i) {
        INFO("slot " << i);
        REQUIRE_THAT(got[i], Catch::Matchers::WithinAbs(want[i], 1e-6));
    }
}

TEST_CASE("output metadata e2e: a wrong scale degree reaches the decode", "[integration][e2e]") {
    using P = ScalarMultFixedManual;
    const auto ctx = make_ctx<P>();
    const Recorded rec = P::record(ctx);
    REQUIRE(rec.ref->GetNoiseScaleDeg() == 2);
    hazeOutputMetadata metadata = metadata_of(rec.ref);
    metadata.noise_scale_deg = 1;
    const Replayed r = replay(rec, &metadata);
    REQUIRE(r.c0->GetNoiseScaleDeg() == 1);

    // Decoded at scale degree 1, a degree-2 result is off by a factor of the scale: OpenFHE
    // either refuses it (the approximation error is too high) or returns values far from k*x.
    const auto want = P::want();
    bool decoded_right = false;
    try {
        const auto got = decode(ctx, owner_ciphertext(ctx, rec.ref, r), want.size());
        decoded_right = true;
        for (std::size_t i = 0; i < want.size(); ++i)
            decoded_right = decoded_right && std::abs(got[i] - want[i]) < 1e-3;
    } catch (const std::exception &e) {
        INFO("decode refused: " << e.what());
    }
    REQUIRE_FALSE(decoded_right);
}

TEST_CASE("output metadata e2e: without it the replayed output keeps the template's defaults",
          "[integration][e2e]") {
    // The defaults hazeSetOutputMetadata's documentation describes: OpenFHE's CKKS decode divides
    // by the slot count, so a ciphertext with 0 slots cannot be decoded at all (it is not tried).
    using P = AddFixedManual;
    const auto ctx = make_ctx<P>();
    const Recorded rec = P::record(ctx);
    const Replayed r = replay(rec, nullptr);
    for (const CT *c : {&r.c0, &r.c1}) {
        REQUIRE((*c)->GetScalingFactor() == 1.0);
        REQUIRE((*c)->GetNoiseScaleDeg() == 1);
        REQUIRE((*c)->GetSlots() == 0);
    }
}
