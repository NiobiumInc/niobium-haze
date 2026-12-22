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
// Control surface for the niobium::compiler() singleton: recording is local,
// replay dispatches per target ("local" = replays the on-disk project
// in-process, any other string = HTTP nbcc_fhetch_replay; comparisons stay
// symbolic via kLocalTarget).

#include "core/backend.hpp"

#include "common/errors.hpp"
#include "common/thread_safety.hpp"
#include "core/config.hpp"

#include <atomic>
#include <expected>
#include <filesystem>
#include <iterator>
#include <niobium/compiler.h>
#include <niobium/openfhe/probes.h>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

// Defined in vendor/niobium-fhetch/src/local_replay.cpp, linked in via
// libnbfhetch.a; forward-declared because its header is private to the vendor tree.
namespace niobium {
bool run_local_replay_from_project(const std::filesystem::path &dir);
} // namespace niobium

namespace haze {

namespace {

// Bring niobium::compiler() up from the frozen ReplayConfig (target, program
// info, pinned directory), running the vendor init sequence once.
// ensure_initialized is the sole caller and owns the idempotence guard and the
// config-finalized precondition; this may throw (vendor init), and that caller
// contains it.
void bootstrap_compiler() {
    const ReplayConfig &rc = replay_config();
    const std::string &program_name = rc.program_name();
    const std::string &program_version = rc.program_version();
    const std::string &program_description = rc.program_description();

    // Synthesize a minimal argv — compiler().init() exposes no setters; it
    // copies argv during the call, so function-local storage is safe.
    // Hardware ring-dim/prime compatibility is the compiler's job at dispatch;
    // the record/replay bridge always skips those checks.
    std::string prog_storage = program_name;
    std::string target_arg_storage = "--target=" + rc.target();
    std::string no_ring_check_storage = "--no-ring-dim-check";
    std::string no_prime_check_storage = "--no-prime-check";
    // Always explicit, including "O0": the vendor Compiler singleton never
    // resets impl_->opt_level between init() calls, so omitting the flag would
    // leak a prior configure's level into this one instead of reverting to a
    // real default; "O0" itself is a downstream no-op either way.
    std::string opt_level_arg_storage = "--opt-level=O" + std::to_string(rc.opt_level());
    // The text .fhetch trace, as before niobium-fhetch made the binary .fhex its
    // default: haze's tests and its consumers read the text form. Explicit for
    // the same reason as the opt level (the singleton keeps a prior choice).
    std::string trace_format_storage = "--trace-format=text";
    char *argv[] = {prog_storage.data(),
                    target_arg_storage.data(),
                    no_ring_check_storage.data(),
                    no_prime_check_storage.data(),
                    opt_level_arg_storage.data(),
                    trace_format_storage.data(),
                    nullptr};
    int argc = static_cast<int>(std::size(argv)) - 1;
    niobium::compiler().init(argc, argv);
    niobium::compiler().set_program_info(program_name, program_version, program_description);
    // A pinned output dir must be re-applied after set_program_info (which
    // resets it to cwd/<name>) and before the first trace write.
    if (rc.has_program_directory())
        niobium::compiler().set_program_directory(rc.program_directory());
    // Input values live in the spill store and the on-disk project; captured_inputs
    // carry metadata only.
    niobium::compiler().enable_input_streaming(true);
}

} // namespace

// Both bring-up sites — first compute and the replay bridge pre-init — call this,
// so the vendor init runs exactly once per epoch (whichever arrives first); the
// other fast-paths on initialized_.
std::expected<void, HazeInternalError> CompilerBackend::ensure_initialized() noexcept {
    // Lock-free fast path for the common case where init has already
    // completed. The acquire load pairs with the release store below so
    // any reads after this point see the fully-initialized state.
    if (initialized_.load(std::memory_order_acquire))
        return {};

    // Slow path: serialize concurrent first callers so init runs once.
    HazeLockGuard lock(init_mutex_);
    if (initialized_.load(std::memory_order_relaxed))
        return {};

    // Configuration must be finalized by an explicit hazeConfigureDevice()
    // first; bring-up only READS the frozen config — it never finalizes, so the
    // compute path never mutates config state (hence needs no lock for it).
    if (!config_finalized()) {
        record_internal_error(HazeInternalError::NotConfigured,
                              "CompilerBackend::ensure_initialized: hazeConfigureDevice() "
                              "not called before first compute");
        return std::unexpected(HazeInternalError::NotConfigured);
    }

    // niobium::compiler() can throw (bad_alloc, config errors); catch here
    // so a thrown init becomes BackendInitFailed, not a process termination.
    try {
        bootstrap_compiler();
        // Records the path config.cpp pinned into the vendor compiler at
        // configure time, resolved once, here, the way the vendor compiler's
        // own file opens resolve it: made absolute against the working
        // directory at bring-up, then weakly_canonical, which follows every
        // symlink in the part that exists and normalises the rest. When
        // hazeReplayConfig::remove_program_directory was set,
        // ReplayConfig::create already resolved program_directory with
        // std::filesystem::canonical(), so this returns that same path. A
        // throw from either call is caught below like any bring-up failure.
        recorded_program_directory_ = std::filesystem::weakly_canonical(
            std::filesystem::absolute(niobium::compiler().get_program_directory()));
        // haze emits IR via fhetch::sr_* directly, so the OpenFHE-side CPROBE
        // capture path is dead weight; mute it globally. Distinct from
        // openfhe_cprobe_pause_recording, which would also silence sr_*.
        openfhe_suppress_probes(1);
    } catch (...) {
        record_internal_error(HazeInternalError::BackendInitFailed,
                              "CompilerBackend::ensure_initialized");
        return std::unexpected(HazeInternalError::BackendInitFailed);
    }

    initialized_.store(true, std::memory_order_release);
    return {};
}

bool CompilerBackend::is_initialized() const noexcept {
    return initialized_.load(std::memory_order_acquire);
}

bool CompilerBackend::start_epoch() noexcept {
    // Catch so a vendor throw cannot cross this noexcept frame.
    try {
        niobium::compiler().start_epoch();
        return true;
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::start_epoch");
        return false;
    }
}

bool CompilerBackend::start_recording() noexcept {
    try {
        niobium::compiler().start();
        return true;
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::start_recording");
        return false;
    }
}

bool CompilerBackend::stop_recording() noexcept {
    // Upstream stop() (not stop_epoch()) also writes fhetch_replay.json;
    // its filesystem I/O can throw, and this frame is reached through
    // noexcept hazeFlush.
    try {
        return niobium::compiler().stop();
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::stop_recording");
        return false;
    }
}

std::optional<std::filesystem::path> CompilerBackend::program_stem() noexcept {
    try {
        return niobium::compiler().get_program_directory() / niobium::compiler().program_name();
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::program_stem");
        return std::nullopt;
    }
}

std::filesystem::path CompilerBackend::binding_record_path(const std::filesystem::path &stem) {
    return stem.string() + ".nbbr";
}

std::filesystem::path CompilerBackend::output_metadata_path(const std::filesystem::path &stem) {
    return stem.string() + ".nbom";
}

bool CompilerBackend::wrote_binding_files(const std::filesystem::path &stem,
                                          bool with_metadata) noexcept {
    try {
        std::error_code ec;
        return std::filesystem::exists(binding_record_path(stem), ec) &&
               (!with_metadata || std::filesystem::exists(output_metadata_path(stem), ec));
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::wrote_binding_files");
        return false;
    }
}

void CompilerBackend::clear_captured() noexcept {
    try {
        niobium::compiler().clear_captured();
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::clear_captured");
    }
}

void CompilerBackend::reset_compiler() noexcept {
    try {
        niobium::compiler().reset();
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "CompilerBackend::reset_compiler");
    }
}

bool CompilerBackend::replay() noexcept {
    // replay() can throw on transport-route resource exhaustion (e.g. fork
    // failure), and the local branch's OpenFHE/cereal/filesystem calls also
    // throw on their own faults; catch both here so the C ABI surfaces
    // BackendReplayFailed cleanly.
    try {
        // Local replays the on-disk project so every target consumes identical
        // artifacts; the in-process captured_inputs path is retired.
        if (replay_config().target_is_local())
            return niobium::run_local_replay_from_project(
                niobium::compiler().get_program_directory());
        return niobium::compiler().replay();
    } catch (...) {
        record_internal_error(HazeInternalError::BackendReplayFailed, "CompilerBackend::replay");
        return false;
    }
}

std::filesystem::path CompilerBackend::reset() noexcept {
    HazeLockGuard lock(init_mutex_);
    initialized_.store(false, std::memory_order_release);
    return std::exchange(recorded_program_directory_, {});
}

std::filesystem::path CompilerBackend::program_directory() noexcept {
    HazeLockGuard lock(init_mutex_);
    return recorded_program_directory_;
}

} // namespace haze
