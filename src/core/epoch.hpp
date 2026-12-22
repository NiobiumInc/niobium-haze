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
#pragma once

#include "common/errors.hpp"
#include "common/handle.hpp"
#include "common/thread_safety.hpp"
#include "core/input_spill.hpp"
#include "core/mrp_registry.hpp"
#include "core/upload_files.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <haze/haze_types.h>
#include <map>
#include <niobium/fhetch_api.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace haze {

// fhetch's copy sentinel (TraceWriter COPY_MODULUS_VALUE); doubles as the
// "modulus unknown" marker for the addr->modulus tracking below.
inline constexpr uint64_t kCopyModulus = 0xFFFFFFFFFFFFFFFFULL;

// Records a pass-through copy of x: sr_addps imm=0 at the kCopyModulus sentinel,
// which the executor lowers as a register copy (modulus-table index 0). The
// copy's real modulus rides as metadata, bound to `modulus`; kCopyModulus
// leaves the sentinel binding.
niobium::fhetch::Polynomial emit_copy(const niobium::fhetch::Polynomial &x,
                                      uint64_t modulus) noexcept;

class DeviceState;
class EpochState;
EpochState &epoch() noexcept; // defined in device_state.cpp

// Per-epoch polymap/pending-output/recording state (a DeviceState member), drained at flush by
// replay_and_populate(); public methods take mutex_, _locked variants require it held via
// EpochSession (enforced by clang -Wthread-safety).
class EpochState {
  public:
    // The mutex itself; EpochSession is the canonical acquirer.
    HazeMutex &mutex() noexcept HAZE_RETURN_CAPABILITY(mutex_) { return mutex_; }

    // ---- Public methods (take mutex_ internally) ----

    // Drop any binding for `addr` so the next read rebuilds from shadow (memset/free route
    // here; H2D and D2D rebind in place via tag_h2d_input_locked / copy_result_locked).
    void invalidate(DevAddr addr) noexcept HAZE_EXCLUDES(mutex_);

    // D2H for `dst`/`count` bytes from `src`: a live spill-store address serves pre-flush
    // reads of a tagged input straight from disk, otherwise falls through to the allocator's
    // shadow (a compute result, or an address never tagged as an input).
    std::expected<void, HazeInternalError> copy_to_host(void *dst, DevAddr src,
                                                        size_t count) noexcept
        HAZE_EXCLUDES(mutex_);

    // Finalize the epoch: tag outputs, write the trace, dispatch replay,
    // populate shadow buffers; a TRUE no-op when not recording or nothing
    // is tagged (the open recording and bindings survive).
    std::expected<void, HazeInternalError> replay_and_populate() noexcept HAZE_EXCLUDES(mutex_);

    // Finalize and write the program directory WITHOUT replay/population
    // (backs hazeWriteProgram); same true-no-op rule as replay_and_populate.
    // Rejects with InvalidArgument, unconditionally, when
    // ReplayConfig::remove_program_directory is set (see config.hpp).
    std::expected<void, HazeInternalError> write_program() noexcept HAZE_EXCLUDES(mutex_);

    // Declare `addr` an output (backs hazeTagOutput); does NOT start a recording — tagging
    // with nothing recorded (empty poly_map_) returns SourceUnavailable.
    std::expected<void, HazeInternalError> tag_output(DevAddr addr) noexcept HAZE_EXCLUDES(mutex_);

    // Read-only query (backs hazeInputGroupName): the MRP input group name last minted for
    // `addr`, or SourceUnavailable if none is live this epoch. Never starts or perturbs a
    // recording.
    std::expected<std::string, HazeInternalError> input_group_name(DevAddr addr) noexcept
        HAZE_EXCLUDES(mutex_);

    // Read-only query (backs hazeOutputGroupName): the name the outputs index will give the
    // pending output `addr` belongs to (its MRP group's, else its own one-limb name), or
    // SourceUnavailable if `addr` is not a pending output. Never starts or perturbs a recording.
    std::expected<std::string, HazeInternalError> output_group_name(DevAddr addr) noexcept
        HAZE_EXCLUDES(mutex_);

    // Backs hazeSetOutputMetadata: records what the pending output `addr` belongs to is decoded
    // with, under the name output_group_name gives it. InvalidArgument for a value out of range,
    // or one that differs from another group's under the output's label; SourceUnavailable for
    // an addr that is not a pending output.
    std::expected<void, HazeInternalError>
    set_output_metadata(DevAddr addr, const hazeOutputMetadata &metadata) noexcept
        HAZE_EXCLUDES(mutex_);

    // Back hazeLabelInput / hazeLabelOutput: label the trace input input_group_name names for
    // `addr`, or the pending output output_group_name names, as big polynomial `big_poly` of the
    // object `label`, in binding_labels() under that name. InvalidArgument for a label not valid
    // for the call or a big_poly above 65534, and for an output with no output metadata, no
    // residue of a known prime, or metadata other than another group's under the same label;
    // SourceUnavailable for an addr with no such name. Handed over at the finalize
    // (resolve_labels_locked).
    std::expected<void, HazeInternalError> label_input(DevAddr addr, std::string_view label,
                                                       uint32_t big_poly) noexcept
        HAZE_EXCLUDES(mutex_);
    std::expected<void, HazeInternalError> label_output(DevAddr addr, std::string_view label,
                                                        uint32_t big_poly) noexcept
        HAZE_EXCLUDES(mutex_);
    // Backs hazeDropLabels: empties binding_labels(), under mutex_ so that no finalize is
    // reading them.
    void drop_labels() noexcept HAZE_EXCLUDES(mutex_);

    void reset() noexcept HAZE_EXCLUDES(mutex_);

    // ---- Locked methods (caller holds mutex_) ----

    // Initialise the compiler backend (idempotent) and start recording.
    void ensure_recording_locked() HAZE_REQUIRES(mutex_);

    // Compute-prelude gate: NotConfigured when hazeConfigureDevice() never ran,
    // BackendInitFailed otherwise.
    std::expected<void, HazeInternalError> require_recording_locked() const noexcept
        HAZE_REQUIRES(mutex_);

    // Resolve `addr` (first reference builds from shadow and tags as input); returns a copy
    // so in-place compute doesn't invalidate the source. A failed promotion (put/bind/tag)
    // restores the shadow and leaves no addr-scoped record behind (a re-upload's superseded
    // record is dropped, which a later D2H reads correctly from the restored shadow). Every
    // current caller is itself noexcept, so a rethrow here terminates: the rollback exists
    // for state coherence at the moment of failure, not for a caller to observably recover.
    std::expected<niobium::fhetch::Polynomial, HazeInternalError>
    lookup_or_create_locked(DevAddr addr) HAZE_REQUIRES(mutex_);

    // True if `addr` currently holds bytes uploaded by a plain hazeMemcpy(H2D),
    // which names no prime. Recorded when the upload happens rather than
    // reconstructed later: an op-time promotion of never-uploaded bytes
    // (lookup_or_create_locked) is also a live-in without a modulus, so the two
    // are indistinguishable after the fact.
    bool is_undeclared_upload_locked(DevAddr addr) const noexcept HAZE_REQUIRES(mutex_);

    // Bind `addr` to `poly` (output-hood stays explicit via tag_output_locked);
    // `modulus` records the residue's real modulus (kCopyModulus = unknown)
    // for later copy/automorph recovery, and any stale shadow at `addr` is
    // evicted so a pre-flush D2H reports OutputNotFlushed.
    void store_compute_result_locked(DevAddr addr, niobium::fhetch::Polynomial poly,
                                     uint64_t modulus = kCopyModulus) noexcept
        HAZE_REQUIRES(mutex_);

    // Real modulus last recorded for `addr` by a modulus-carrying op, or
    // kCopyModulus if none (raw input, or a result whose op had no modulus).
    uint64_t recorded_modulus_locked(DevAddr addr) const noexcept HAZE_REQUIRES(mutex_);

    // Declare `addr` an output (idempotent; caller error unless bound in poly_map_); tagging
    // any residue of a known MRP group tags the whole ciphertext and promotes the group.
    std::expected<void, HazeInternalError> tag_output_locked(DevAddr addr) HAZE_REQUIRES(mutex_);

    // Record a pass-through copy dst <- src; pass the residue's real modulus when known (MRP
    // D2D has base[i]), otherwise it is recovered from the source so copies of modulus-bound
    // values stay probe-serializable on transport and only a never-modulus-bound address (raw
    // opaque H2D buffer) stays sentinel-only.
    std::expected<void, HazeInternalError>
    copy_result_locked(DevAddr dst, DevAddr src, uint64_t modulus = kCopyModulus) noexcept
        HAZE_REQUIRES(mutex_);

    // Eagerly tag the H2D'd shadow bytes at `addr` as a fhetch input via a non-evicting read
    // (shadow survives for compute-free D2H); violated H2D post-conditions (ring_dim set,
    // shadow populated) are internal errors. Modulus-less by construction: a plain hazeMemcpy
    // carries no prime, so any stale one is dropped (see tag_h2d_mrp_input_locked for the
    // declared-modulus path). A failed tag restores the shadow and leaves no addr-scoped
    // record behind (a re-upload's superseded record is dropped, which a later D2H reads
    // correctly from the restored shadow).
    std::expected<void, HazeInternalError> tag_h2d_input_locked(DevAddr addr) noexcept
        HAZE_REQUIRES(mutex_);

    // Tag one MRP input for an H2D upload whose caller declared `moduli` (hazeMemcpyMrpFormat),
    // binding each residue's real modulus instead of erasing it. Emits exactly one entry per
    // upload - the sole input tag a grouped residue ever gets, so nothing downstream has to
    // decide which of two entries governs an address. All-or-nothing: residues are collected
    // locally before any is spilled, so a failed tag restores every shadow and leaves no
    // addr-scoped record behind (a re-upload's superseded record is dropped, which a later
    // D2H reads correctly from the restored shadow).
    std::expected<void, HazeInternalError>
    tag_h2d_mrp_input_locked(std::span<const DevAddr> addrs, std::span<const uint64_t> moduli,
                             niobium::fhetch::Format format) noexcept HAZE_REQUIRES(mutex_);
    // The same input entry with no words: nothing read, nothing spilled (hazeDeclareMrp).
    std::expected<void, HazeInternalError>
    tag_declared_mrp_input_locked(std::span<const DevAddr> addrs,
                                  std::span<const uint64_t> moduli) noexcept HAZE_REQUIRES(mutex_);

    // Register an MRP-shaped grouping so replay emits a single fhetch::tag_output(name, MRP);
    // re-registration is latest-write-wins (identical membership no-ops, anything else
    // replaces/evicts).
    std::expected<void, HazeInternalError> record_mrp_group_locked(std::span<const DevAddr> addrs,
                                                                   std::span<const uint64_t> moduli,
                                                                   std::string &&name)
        HAZE_REQUIRES(mutex_);

    // Stable per-epoch counter name ("haze_mrp_out_N") for the output group led by `leading`;
    // invalidate() drops it so a recycled allocation gets a fresh name.
    std::string mrp_group_name_locked(DevAddr leading) HAZE_REQUIRES(mutex_);

    EpochState(const EpochState &) = delete;
    EpochState &operator=(const EpochState &) = delete;

  private:
    friend class DeviceState;
    EpochState() = default;

    // Tag pending SRP + MRP outputs for fhetch (shared by replay_and_populate and
    // write_program); returns the binding error without clearing state.
    std::expected<void, HazeInternalError> tag_pending_outputs_locked() HAZE_REQUIRES(mutex_);

    // The MRP group `name` exports, from its residues' bindings; MissingPolyMapBinding, recorded,
    // when one has none.
    std::expected<niobium::fhetch::MRP, HazeInternalError>
    group_value_locked(const std::string &name, const MrpGroupRegistry::Group &group) const
        HAZE_REQUIRES(mutex_);

    // What the recorder takes from the labels at the finalize.
    struct HandedLabel {
        std::string label;
        uint32_t big_poly = 0;
        niobium::fhetch::MRP value;
    };
    struct HandedLabels {
        std::vector<HandedLabel> labels;
        std::map<std::string, hazeOutputMetadata> metadata; // by output label
        // The labelled inputs, keys and constants that hold their words, for the upload files
        // (core/upload_files.hpp). One recorded without them (hazeDeclareMrp) is its owner's to
        // supply, and is not here.
        std::vector<UploadPoly> uploads;
    };
    // binding_labels() as the recorder takes them: each label's value, and each output label's
    // metadata. InvalidArgument, with the reason recorded, for a set the recorder could not write
    // whole, with a label of an output that is no longer pending (that output is no output of
    // the program), or with an input, key or constant that has some big polynomials uploaded
    // and others declared without their words.
    std::expected<HandedLabels, HazeInternalError> resolve_labels_locked() const
        HAZE_REQUIRES(mutex_);
    // Hands `handed` to fhetch (tag_label, tag_output_metadata), each prime at the root haze
    // transforms it at.
    static void hand_labels(const HandedLabels &handed);
    // The value the pending output `name` is exported with, or nullopt when it has none (one
    // residue with no known prime).
    std::optional<niobium::fhetch::MRP> output_value_locked(const std::string &name) const
        HAZE_REQUIRES(mutex_);
    // Why the output `name` cannot take `label` now, or nullopt: it has no output metadata, no
    // value, or metadata other than another group's under `label`.
    std::optional<std::string> output_label_refusal_locked(const std::string &name,
                                                           std::string_view label) const
        HAZE_REQUIRES(mutex_);
    // label_input and label_output, by `output`.
    std::expected<void, HazeInternalError> set_label(DevAddr addr, std::string_view label,
                                                     uint32_t big_poly, bool output) noexcept
        HAZE_EXCLUDES(mutex_);

    // Shared finalize entry: true no-op when idle or nothing tagged, else
    // tag outputs and materialize (run_replay=false stops after the trace).
    std::expected<void, HazeInternalError> finalize_locked(bool run_replay) HAZE_REQUIRES(mutex_);

    // finalize_locked behind a catch-all: a vendor throw becomes an error at
    // the C ABI instead of terminating through the noexcept flush entries.
    std::expected<void, HazeInternalError> finalize_guarded_locked(bool run_replay)
        HAZE_REQUIRES(mutex_);

    // Backend/bridge orchestration for a finalized epoch (stop, replay,
    // populate shadows); defined in core/materialize.cpp to keep OpenFHE /
    // replay-bridge includes out of epoch.cpp. Never clears state — the
    // caller does that after it returns.
    // `handed`: the labels handed to the recorder. The upload files (core/upload_files.hpp) an
    // earlier recording of this program left are removed first. With any label, the recorder's
    // stop() must have written the binding record, and the output metadata when an output is
    // described (InvalidArgument otherwise), and `handed.uploads` are then written.
    std::expected<void, HazeInternalError> materialize_epoch(bool run_replay,
                                                             const HandedLabels &handed)
        HAZE_REQUIRES(mutex_);

    void clear_state_locked() noexcept HAZE_REQUIRES(mutex_);

    // Replaces bringup_failure_ with what g_error_detail gained during `attempt`
    // (the failed bring-up attempt's own detail) and takes it back out of the
    // slot, so repeated failed bring-ups cannot grow it.
    void latch_bringup_failure_locked(ErrorDetailCapture &attempt) noexcept HAZE_REQUIRES(mutex_);

    // Release the vendor input/probe registries. Callable only when the vendor
    // recorder is closed, or when the whole vendor compiler is about to be
    // discarded (hazeDeviceReset): either way, the address-counter roll-back
    // must alias no live trace.
    void release_fhetch_registries_locked() noexcept HAZE_REQUIRES(mutex_);

    void ensure_output_tag_locked(DevAddr addr) HAZE_REQUIRES(mutex_);

    // The name the outputs index will give the pending output `addr` belongs to, as
    // tag_pending_outputs_locked exports it; nullptr when `addr` is not a pending output.
    const std::string *pending_output_name_locked(DevAddr addr) const HAZE_REQUIRES(mutex_);
    // True while `name` is a pending output's name, as tag_pending_outputs_locked exports it: a
    // pending MRP group, or a pending_outputs_ entry in no pending group.
    bool output_pending_locked(const std::string &name) const HAZE_REQUIRES(mutex_);

    void note_result_format_locked(DevAddr addr) HAZE_REQUIRES(mutex_);

    // Lock order: see the canonical DAG in common/thread_safety.hpp
    // (epoch → allocator only; config scalars are read lock-free).
    HazeMutex mutex_;
    // Every poly in flight this epoch; pending_outputs_ is the addr-keyed subset naming outputs.
    std::unordered_map<DevAddr, niobium::fhetch::Polynomial> poly_map_ HAZE_GUARDED_BY(mutex_);
    std::unordered_map<DevAddr, std::string> pending_outputs_ HAZE_GUARDED_BY(mutex_);
    // addr -> real modulus from the last modulus-carrying op, in lockstep with
    // poly_map_; cleared per epoch and dropped on invalidate.
    std::unordered_map<DevAddr, uint64_t> addr_modulus_ HAZE_GUARDED_BY(mutex_);
    // Addrs whose current bytes arrived by a plain modulus-less hazeMemcpy(H2D);
    // backs is_undeclared_upload_locked. Written only where the upload happens.
    std::unordered_set<DevAddr> undeclared_uploads_ HAZE_GUARDED_BY(mutex_);
    // Addrs whose materialized shadow holds a coefficient-form result, so promoting it to an
    // input keeps that form. Outlives clear_state_locked, as the shadow does.
    std::unordered_set<DevAddr> coefficient_results_ HAZE_GUARDED_BY(mutex_);
    // MRP group bookkeeping; invariants documented on MrpGroupRegistry.
    MrpGroupRegistry mrp_ HAZE_GUARDED_BY(mutex_);
    // What each MRP upload or declaration of this epoch tagged, by its group name: the value a
    // label of it names. The trace input lasts the epoch, so a later free, upload or compute at
    // its addrs changes poly_map_, not this.
    std::unordered_map<std::string, niobium::fhetch::MRP> input_values_ HAZE_GUARDED_BY(mutex_);
    uint64_t input_counter_ HAZE_GUARDED_BY(mutex_) = 0;
    uint64_t output_counter_ HAZE_GUARDED_BY(mutex_) = 0;
    bool recording_ HAZE_GUARDED_BY(mutex_) = false;
    // The latest failed bring-up attempt's detail, which require_recording_locked
    // appends. Cleared by a successful bring-up, a flush or a reset.
    std::string bringup_failure_ HAZE_GUARDED_BY(mutex_);

    // Friend so EpochSession's ACQUIRE/RELEASE attributes can name mutex_.
    friend class EpochSession;
};

// RAII guard for compute entry points: takes the epoch mutex, then on first
// compute brings the backend up and enters recording mode for the session
// lifetime (EpochState::ensure_recording_locked, under the lock).
class HAZE_SCOPED_CAPABILITY EpochSession {
  public:
    EpochSession() HAZE_ACQUIRE(epoch().mutex_) : guard_(epoch_mutex()) {
        epoch().ensure_recording_locked();
    }
    // guard_'s destructor unlocks; HAZE_RELEASE only declares the hand-off to TSA.
    ~EpochSession() HAZE_RELEASE() = default;

    EpochSession(const EpochSession &) = delete;
    EpochSession &operator=(const EpochSession &) = delete;

  private:
    // The epoch mutex reference for the guard; the capability annotation lets TSA
    // track the acquisition through the singleton accessor.
    static HazeMutex &epoch_mutex() noexcept HAZE_RETURN_CAPABILITY(epoch().mutex_);

    HazeLockGuard guard_;
};

// haze:: entry points for the api/ shims (HazeInternalError translates at the C ABI edge);
// they forward to the EpochState members above (or the allocator), which carry the contract.

// Backs hazeMemcpy D2H (EpochState::copy_to_host): a tagged input still spilled reads from
// disk, otherwise a shadow read; unmaterialized bytes read as OutputNotFlushed.
std::expected<void, HazeInternalError> copy_to_host(void *dst, DevAddr src, size_t count) noexcept;

// Backs hazeWriteProgram (EpochState::write_program).
std::expected<void, HazeInternalError> write_program() noexcept;

// Backs hazeTagOutput (EpochState::tag_output).
std::expected<void, HazeInternalError> tag_output(DevAddr addr) noexcept;

// Backs hazeInputGroupName (EpochState::input_group_name).
std::expected<std::string, HazeInternalError> input_group_name(DevAddr addr) noexcept;

// Backs hazeOutputGroupName (EpochState::output_group_name).
std::expected<std::string, HazeInternalError> output_group_name(DevAddr addr) noexcept;

// Backs hazeSetOutputMetadata (EpochState::set_output_metadata).
std::expected<void, HazeInternalError>
set_output_metadata(DevAddr addr, const hazeOutputMetadata &metadata) noexcept;

// Back hazeLabelInput / hazeLabelOutput (EpochState::label_input / label_output).
std::expected<void, HazeInternalError> label_input(DevAddr addr, std::string_view label,
                                                   uint32_t big_poly) noexcept;
std::expected<void, HazeInternalError> label_output(DevAddr addr, std::string_view label,
                                                    uint32_t big_poly) noexcept;

// Backs hazeDropLabels (EpochState::drop_labels).
void drop_labels() noexcept;

// Backs hazeFlush (EpochState::replay_and_populate).
std::expected<void, HazeInternalError> flush() noexcept;

// D2D as a recorded pass-through copy (always starts an epoch): `dst` must
// be live and `count` must equal the polynomial size — partial D2D is
// unexpressible in the IR (InvalidArgument; oversized is PolySizeMismatch).
std::expected<void, HazeInternalError> copy_device_to_device(DevAddr dst, DevAddr src,
                                                             size_t count) noexcept;

// H2D-time eager-tag: register the H2D'd buffer at `addr` as a fhetch input
// (EpochState::tag_h2d_input_locked).
std::expected<void, HazeInternalError> tag_h2d_input(DevAddr addr) noexcept;

} // namespace haze
