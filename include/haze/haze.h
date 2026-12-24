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
#ifndef HAZE_H
#define HAZE_H

#include <haze/haze_types.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Device management.
//
// hazeDeviceSynchronize is a no-op returning HAZE_SUCCESS (HAZE records synchronously, so there
// is no background work to wait for); it does NOT execute the recording — call hazeFlush()
// before reading results back.
//
// hazeDeviceReset mirrors cudaDeviceReset: it clears all process-global HAZE state (allocator
// pool, epoch, compiler backend, configuration, streams, events, active device) and the calling
// thread's last-error code and message (hazeGetLastError / hazeGetLastErrorMessage). When the
// configuration just cleared had hazeReplayConfig::remove_program_directory set, it also
// recursively deletes the program directory this session actually recorded into (captured at
// bring-up, not re-derived from the compiler or the working directory at reset time — a caller
// that has since changed its working directory does not redirect the deletion), as the last
// step, best-effort: reset() cannot fail, so a filesystem error there is logged, not surfaced.

HAZE_API hazeError_t hazeGetDeviceCount(int *count) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeSetDevice(int device) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGetDevice(int *device) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGetDeviceProperties(hazeDeviceProp *prop, int device) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeDeviceSynchronize(void) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeDeviceReset(void) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeDeviceEnablePeerAccess(int peer, unsigned int flags) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeDeviceCanAccessPeer(int *can_access, int device, int peer) HAZE_NOEXCEPT;

// Device memory: allocation, free, host-pinned buffers, pointer attributes.
//
// hazeMalloc returns one FHETCH-addressable polynomial: `size` must equal the configured
// polynomial size (= ring_dim * sizeof(uint64_t)) or HAZE_ERROR_SIZE_MISMATCH is returned, and
// calls before hazeConfigureDevice return HAZE_ERROR_CONFIGERR; non-polynomial host-side
// scratch should use hazeHostAlloc (or ordinary host allocation).
//
// The async variants behave identically to their sync counterparts: `stream` is accepted for
// CUDA-shape parity but intentionally not honoured for ordering, because HAZE records FHETCH IR
// and stream-relative ordering is meaningless until hazeFlush() materializes the program.
//
// hazePointerGetAttributes returns HAZE_SUCCESS for any non-null `attrs`: hazeMalloc /
// hazeMallocAsync pointers report HAZE_MEMORY_TYPE_DEVICE, hazeHostAlloc pointers report
// HAZE_MEMORY_TYPE_HOST, and any other pointer reports HAZE_MEMORY_TYPE_UNREGISTERED, matching
// cudaPointerGetAttributes from CUDA 11 onward.

HAZE_API hazeError_t hazeMalloc(void **ptr, size_t size) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeFree(void *ptr) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMallocAsync(void **ptr, size_t size, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeFreeAsync(void *ptr, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeHostAlloc(void **ptr, size_t size, unsigned int flags) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeFreeHost(void *ptr) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazePointerGetAttributes(hazePointerAttributes *attrs,
                                              const void *ptr) HAZE_NOEXCEPT;

// Data transfer: H2D, D2H, D2D, memset, peer copies.
//
// Outputs are explicit — HAZE records compute lazily and does not infer which results you want
// back: the canonical pattern is compute -> hazeTagOutput(ptr) -> hazeFlush() ->
// hazeMemcpy(D2H), and a D2H of an address that was not tagged-and-flushed returns
// HAZE_ERROR_NOT_FLUSHED. A plain H2D-then-D2H round-trip needs no tag/flush — the uploaded
// bytes are returned as-is. A compute result or D2D copy landing on an address drops any
// previously uploaded bytes there, so D2H errors with HAZE_ERROR_NOT_FLUSHED until tag+flush
// rather than returning stale data. A PARTIAL H2D write to an address whose bytes were
// already tagged as a recording input lands on a fresh, zero-filled buffer of the full
// polynomial size, not on the previously uploaded bytes.
//
// D2D copies whole polynomials: `count` must equal the polynomial size (partial copies are
// unexpressible in the IR — HAZE_ERROR_INVALID_VALUE; oversized is HAZE_ERROR_SIZE_MISMATCH).
// H2D/D2H accept count <= polynomial size, and a zero `count` (memcpy or memset) is a success
// no-op, per CUDA.

HAZE_API hazeError_t hazeMemcpy(void *dst, const void *src, size_t count,
                                hazeMemcpyKind kind) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMemcpyAsync(void *dst, const void *src, size_t count, hazeMemcpyKind kind,
                                     hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMemset(void *dev_ptr, int value, size_t count) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMemsetAsync(void *dev_ptr, int value, size_t count,
                                     hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMemcpyPeerAsync(void *dst, int dst_device, const void *src, int src_device,
                                         size_t count, hazeStream_t stream) HAZE_NOEXCEPT;

// Per-residue (MRP) variant of hazeMemcpy: `dst`/`src` are arrays of `base_len` poly pointers
// and `count` is bytes-per-residue, applied to every residue under `kind`. `base` (the
// per-residue primes, see the MRP block below) is validated for every `kind` and carried by
// H2D and D2D. H2D records the upload as ONE MRP input holding base[i] per residue - the only
// input entry those addresses ever get, so a consumer never has to decide which of several
// recorded entries governs an address; upload a ciphertext's residues this way rather than
// through a per-limb hazeMemcpy loop, which cannot name their primes and so is rejected
// (HAZE_ERROR_INVALID_VALUE) by a later multi-residue MRP op. D2D records a per-residue
// pass-through copy under base[i] and registers the dst as an MRP output group. D2H is a
// pure shadow read.
HAZE_API hazeError_t hazeMemcpyMrp(void *const *dst, const void *const *src, size_t count,
                                   hazeMemcpyKind kind, const uint64_t *base,
                                   size_t base_len) HAZE_NOEXCEPT;

// hazeMemcpyMrp with the polynomial form of H2D bytes declared; hazeMemcpyMrp passes
// HAZE_POLY_FORMAT_EVALUATION. An unknown format, or COEFFICIENT with D2H or D2D, returns
// HAZE_ERROR_INVALID_VALUE.
HAZE_API hazeError_t hazeMemcpyMrpFormat(void *const *dst, const void *const *src, size_t count,
                                         hazeMemcpyKind kind, const uint64_t *base, size_t base_len,
                                         hazePolyFormat format) HAZE_NOEXCEPT;

// Read-only query, never starting, finalizing or perturbing an epoch: writes into `out` (NUL-
// terminated) the MRP input group name minted for the H2D upload that most recently wrote `ptr`'s
// address — re-uploading the same address, by hazeMemcpyMrp or a plain hazeMemcpy, answers the
// newer name (a plain hazeMemcpy(H2D) governs the address under its own, unnamed entry, so the
// prior MRP name stops answering for it). A compute result stored at an uploaded address does
// NOT drop the name: the address hasn't changed hands, and the entry remains a live input of the
// program under construction. HAZE_ERROR_SOURCE_UNAVAILABLE if `ptr` names no live upload this
// epoch: never uploaded, an output-only address, or the binding dropped by
// hazeFree/hazeFreeMrp/hazeMemset on that address, or by an epoch finalize (hazeFlush /
// hazeWriteProgram with something pending) or hazeDeviceReset — any error-path epoch clear
// (a contained throw during tagging or finalize) drops every name the same way. A write_program
// with nothing pending preserves the epoch, so a name recorded before it still answers after.
// `out_len` must hold the name plus its NUL terminator (64 bytes always suffices); a buffer too
// short returns HAZE_ERROR_INVALID_VALUE with `out` left untouched (no truncation). NULL
// `ptr`/`out` or `out_len == 0` returns HAZE_ERROR_INVALID_VALUE; HAZE_ERROR_INTERNAL on an
// internal failure (e.g. allocation failure copying the name).
HAZE_API hazeError_t hazeInputGroupName(const void *ptr, char *out, size_t out_len) HAZE_NOEXCEPT;

// hazeOutputGroupName: write the name the program's outputs index gives the tagged output `ptr`
// belongs to (the group's "haze_mrp_out_N", or a one-limb output's own name) into `out`, so that a
// caller can say what each output of a recorded program is. Valid from hazeTagOutput(ptr) until
// the epoch's finalize (hazeFlush / hazeWriteProgram), which consumes the pending outputs. An
// address that is not a pending output fails as an address with no input group fails in
// hazeInputGroupName; the buffer rules are hazeInputGroupName's.
HAZE_API hazeError_t hazeOutputGroupName(const void *ptr, char *out, size_t out_len) HAZE_NOEXCEPT;

// hazeSetOutputMetadata: record how the output that the tagged `ptr` belongs to is decoded (its
// scale, scale degree and slots), so that the written program's ciphertext template for that
// output carries them and a replay elsewhere yields a ciphertext its owner can decrypt and
// decode. It applies to the whole output hazeOutputGroupName names for `ptr`; a second call
// replaces the first. Valid over hazeOutputGroupName's window, and dropped with the pending
// outputs at the epoch's finalize. An output that is a CKKS ciphertext needs it: without it the
// output keeps the template's defaults (scale 1, scale degree 1, 0 slots), and the replayed
// ciphertext cannot be decoded as it is, since OpenFHE's CKKS decode divides by the slot count.
// NULL `ptr`/`metadata`, a value outside hazeOutputMetadata's ranges, or for an output with a
// binding label (hazeLabelOutput) a value other than another group's under that label, returns
// HAZE_ERROR_INVALID_VALUE; an address that is not a pending output returns hazeOutputGroupName's
// error.
HAZE_API hazeError_t hazeSetOutputMetadata(const void *ptr,
                                           const hazeOutputMetadata *metadata) HAZE_NOEXCEPT;

// Binding labels: what each value a third party uploads or receives is, so that the written
// program carries a binding record (<program>.nbbr) and output metadata (<program>.nbom) and its
// runner can take inputs and keys by label and return outputs by label (niobium-fhetch's
// BINDING_RECORD.md). A label is a kind prefix and a name: "input:<name>", "key:<name>",
// "const:<name>" or "output:<name>". The name is the caller's and means nothing beyond its kind
// (BINDING_RECORD.md gives the names a recorder conventionally uses for keys). An object's big
// polynomials are numbered as BINDING_RECORD.md's Object layout says: a ciphertext's component c
// is big polynomial c, a key's digit j has its b at 2j and its a at 2j + 1.
//
// hazeLabelInput names the trace input of the upload hazeInputGroupName names for `ptr` (every
// residue of one hazeMemcpyMrp upload or hazeDeclareMrp; a plain hazeMemcpy makes no group, so its
// address takes no label) as big polynomial `big_poly` of the object `label`, whose prefix is not
// "output:". The label follows that trace input, which the program reads for the whole epoch: a
// later upload, hazeFree, hazeFreeMrp or hazeMemset at its addresses leaves it (a later upload is
// another trace input, unlabelled until labelled), and a second call for the same upload replaces
// the first.
//
// hazeLabelOutput names the pending output hazeOutputGroupName names for `ptr` the same way, with
// an "output:" label. Describe the output first: its hazeSetOutputMetadata becomes the label's
// output metadata, the same for every group of the label. The label lasts the epoch: an output
// that stops being pending before the finalize (hazeFree, hazeFreeMrp or hazeMemset on it) is no
// output of the program, so the finalize fails, as below. A second call for the output replaces
// the first.
//
// Each prime is declared as haze transforms it: at the root hazeFheParams::twiddle_generators
// names, or at none, which the recorder takes as the minimal primitive 2N-th root. Labels go to the
// recorder at the epoch's finalize and are dropped with it, or before it by hazeDropLabels. A
// program with labels is written with both files, or its finalize fails: before recording
// anything, hazeFlush and hazeWriteProgram return HAZE_ERROR_INVALID_VALUE for a label set that
// cannot make one binding record (an object with a big polynomial named twice or left out, an
// input, key or constant with some big polynomials uploaded and others declared by hazeDeclareMrp,
// or a labelled output freed or cleared), record nothing and drop every label, so the caller can
// label again, or flush without labels. Should the recorder still refuse the labels (it warns why),
// the program is written without the two files and the finalize returns HAZE_ERROR_INVALID_VALUE.
//
// NULL `ptr`/`label`, a label that is not valid for its call or a `big_poly` above 65534 returns
// HAZE_ERROR_INVALID_VALUE, as hazeLabelOutput does for an output with no output metadata yet, with
// no residue of a known prime, or described other than another group under the same label; an
// address with no input group, or that is not a pending output, returns hazeInputGroupName's or
// hazeOutputGroupName's error. hazeSetOutputMetadata on a labelled output returns
// HAZE_ERROR_INVALID_VALUE for metadata other than another group's under its label.
//
// Every finalize removes the upload files an earlier recording of the program left. A libhaze
// built with the nbbf library then writes each labelled input, key and constant that was uploaded
// with its words (not one declared by hazeDeclareMrp) as NBBF with a label index, next to the
// binding record: <program>.inputs.nbbf, <program>.keys.nbbf and <program>.constants.nbbf, each
// with its .nbli. Only the constants file belongs to a published program: a finalize that cannot
// write it returns HAZE_ERROR_INTERNAL and leaves no upload file. The inputs and keys files are a
// convenience for tests and local tooling, and nothing requires them: a finalize that cannot write
// one succeeds without it.
HAZE_API hazeError_t hazeLabelInput(const void *ptr, const char *label,
                                    uint32_t big_poly) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeLabelOutput(const void *ptr, const char *label,
                                     uint32_t big_poly) HAZE_NOEXCEPT;

// hazeDropLabels: drop every binding label of the epoch, inputs' and outputs' alike, so that the
// finalize writes the program without the two files unless the caller labels again. It is for a
// caller that labels each upload while hazeInputGroupName still names it and learns only later,
// from a value no label can name, that the program must take no uploads: a label follows its
// trace input once the upload is freed, so no other call takes it back. What the outputs are
// decoded with (hazeSetOutputMetadata) stays. Always HAZE_SUCCESS; with no label it changes
// nothing.
HAZE_API hazeError_t hazeDropLabels(void) HAZE_NOEXCEPT;

// hazeDeclareMrp: record `dst[0..base_len)` as one MRP input of `count` bytes per residue,
// residue i under prime base[i], exactly as hazeMemcpyMrp(H2D) would, but without its words:
// nothing is read and nothing spilled. The program's input entry is written with its
// addresses and an empty word file; whoever runs the program supplies the words. A D2H of a
// declared input is an error (it has none). It takes hazeMemcpyMrp(H2D)'s checks: every dst a
// live allocation (HAZE_ERROR_UNKNOWN_ADDRESS) and `count` at most one polynomial
// (HAZE_ERROR_SIZE_MISMATCH); `count == 0` records nothing. Before hazeConfigureDevice it
// records nothing, as an upload does.
HAZE_API hazeError_t hazeDeclareMrp(void *const *dst, size_t count, const uint64_t *base,
                                    size_t base_len) HAZE_NOEXCEPT;

// hazeMallocMrp reserves `num_residues` device polynomials for one MRP group under a single
// allocator lock and writes their addresses into `ptrs[0..num_residues)` (all non-null on
// success); `num_residues` is the group's residue count (the `base_len` passed to the MRP
// compute ops). `size` is bytes per residue and follows hazeMalloc's rules: it must equal the
// configured polynomial size (ring_dim * sizeof(uint64_t)) or HAZE_ERROR_SIZE_MISMATCH is
// returned, and hazeConfigureDevice must precede the first allocation (else
// HAZE_ERROR_CONFIGERR). Like hazeMalloc/hazeFree these are pure allocator operations, never
// recorded into the trace. If the i-th reservation fails, the 0..i-1 already reserved are
// freed and the error returned, leaving `ptrs` unwritten. `num_residues == 0` is a success
// no-op (empty group), but `ptrs == NULL` is checked first, so (NULL, 0) returns
// HAZE_ERROR_INVALID_VALUE; a `num_residues` above the device modulus envelope
// (hazeDeviceProp::maxCiphertextModuli) is rejected the same way.
HAZE_API hazeError_t hazeMallocMrp(void **ptrs, size_t num_residues, size_t size) HAZE_NOEXCEPT;

// hazeFreeMrp frees the MRP group in `ptrs[0..num_residues)` (addresses from hazeMallocMrp or
// any `num_residues` hazeMalloc results) under a single allocator lock: every address is freed
// even if one fails, with the first error returned; NULL entries are skipped, matching
// hazeFree(NULL); freeing a not-currently-allocated address (e.g. a double free) returns
// HAZE_ERROR_UNKNOWN_ADDRESS. `num_residues == 0` is a no-op, but `ptrs == NULL` is checked
// first so (NULL, 0) returns HAZE_ERROR_INVALID_VALUE; a `num_residues` above the device
// modulus envelope is rejected the same way.
HAZE_API hazeError_t hazeFreeMrp(void *const *ptrs, size_t num_residues) HAZE_NOEXCEPT;

// Declare `ptr` an output of the in-flight recording (tagging any one residue of an MRP value
// tags the whole value); HAZE_ERROR_SOURCE_UNAVAILABLE if `ptr` names no recorded value, and a
// later H2D to a tagged address drops the tag. A tag exports the value's final binding and
// shape at flush time: if a later op re-registers the tagged addrs as a different-shaped
// multi-residue value the readback reflects that latest registration, and if a later op claims
// a tagged residue into a different value entirely the original group's multi-residue view is
// dropped (its residues still materialize individually).
HAZE_API hazeError_t hazeTagOutput(void *ptr) HAZE_NOEXCEPT;

// Run the recorded program and populate the tagged outputs' shadow buffers.
// A flush with nothing tagged is a no-op that leaves the in-flight recording
// intact (it is not an epoch reset — use hazeDeviceReset to discard).
HAZE_API hazeError_t hazeFlush(void) HAZE_NOEXCEPT;

/* One-shot device configuration. Fill a hazeFheParams (required) with the ring
 * dimension, ciphertext moduli, and optional per-modulus NTT roots, and optionally
 * a hazeReplayConfig with the target, program metadata, and data-format toggles
 * (pass NULL to accept all defaults, including target "local"). Then call this
 * once — the caller owns both structs; haze copies what it needs and retains no
 * pointer, so no configuration state is held before this call.
 *
 * Must run before any compute, hazeMemcpy(H2D), hazeMalloc, or
 * hazeReplayBridgeInitCryptoContext. Validates the whole config (ring dimension
 * in the device envelope; ciphertext moduli non-zero, contiguous, and unique)
 * and returns HAZE_ERROR_CONFIGERR on a bad config or HAZE_ERROR_INVALID_VALUE
 * on a malformed struct (NULL fhe, a NULL array with a non-zero count, a
 * twiddle_count other than 0 or moduli_count, a twiddle_generators entry that is
 * not a primitive 2N-th root of unity mod its modulus, a
 * hazeReplayConfig::opt_level outside 0-3, a remove_program_directory outside
 * 0-1, remove_program_directory set with no explicit program_directory, with
 * a program_directory that does not already exist as a directory (a missing
 * path, a dangling symlink, or a path naming a non-directory), or with one
 * that resolves to a filesystem root, the current directory, or one of its
 * ancestors); nothing is installed on failure, so a corrected struct may be
 * retried.
 * Re-calling reinstalls the configuration; changing the ring dimension while
 * allocations are live returns HAZE_ERROR_CONFIGERR (free them or reset first).
 * Every ciphertext modulus must be a prime (deterministically checked;
 * HAZE_ERROR_CONFIGERR otherwise) and unique, and at most 63 may be supplied:
 * the device generates one dedicated aux prime for hazeIsHalfModulus (the
 * smallest prime >= 2^30 with p ≡ 1 mod 2*ring_dim not colliding with the
 * supplied moduli) and appends it as the last chain entry.
 *
 * hazeReplayConfig::target selects the niobium-compiler replay target:
 *   1. "local" (the default): libnbfhetch loads the .fhetch trace into its
 *      in-process instruction-set simulator, executes it, and writes ciphertext
 *      probes under <program_dir>/serialized_probes/, so hazeMemcpy(D2H) returns
 *      simulator-computed values with no compiler binary or HTTP transport.
 *   2. "FHE_SIM"/"FUNC_SIM"/"FPGA_TRI"/"fhetch_sim": dispatched over the HTTP
 *      transport (see niobium-client/scripts/fhetch_server.sh), requiring a
 *      built nbcc_fhetch_replay binary on PATH plus a running FHETCH server.
 * Target dispatch happens inside hazeFlush(). Recordings are always
 * ordinary-form: a hardware target applies its own data format (Montgomery
 * residues, bit-reversed coefficient order) at replay and decodes results back
 * before they are read, so the same trace runs on every target. reduced_noise
 * selects centered FBC matching OpenFHE WITH_REDUCED_NOISE. opt_level requests
 * a compiler-side optimization level (0 = the replay driver's own default,
 * 1-3 = -O1..-O3); remove_program_directory (0 or 1) requests that
 * hazeDeviceReset delete program_directory, which must already exist as a
 * directory when the flag is set; see hazeReplayConfig and hazeWriteProgram. */
HAZE_API hazeError_t hazeConfigureDevice(const hazeFheParams *fhe,
                                         const hazeReplayConfig *replay) HAZE_NOEXCEPT;

/* Finalize the recording and write the project directory (.fhetch trace, inputs, ciphertext
 * templates, cryptocontext) WITHOUT running replay; only hazeTagOutput()-declared outputs are
 * emitted, so tag them first. Use it to record where replay isn't available locally and replay
 * elsewhere (e.g. `nbcc_fhetch_replay --project=<dir> --target=<device>` on a remote host).
 * No-op when not recording; nothing is materialized in-process, so a later in-process D2H of
 * an output returns HAZE_ERROR_NOT_FLUSHED.
 * Returns HAZE_ERROR_INVALID_VALUE, recording nothing, whenever
 * hazeReplayConfig::remove_program_directory is set (whether or not a recording is in
 * progress): this call's contract is to publish a complete project on disk, and that flag
 * promises the opposite — hazeDeviceReset deleting the same directory — so the two are
 * mutually exclusive. */
HAZE_API hazeError_t hazeWriteProgram(void) HAZE_NOEXCEPT;

// Streams: nothing executes until hazeFlush() dispatches the recording, so stream-relative
// ordering is not modelled — hazeStreamSynchronize / hazeStreamWaitEvent are no-ops returning
// HAZE_SUCCESS, and the handle/signature surface exists for CUDA-shape porting parity.

HAZE_API hazeError_t hazeStreamCreate(hazeStream_t *stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeStreamCreateWithPriority(hazeStream_t *stream, unsigned int flags,
                                                  int priority) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeStreamDestroy(hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeStreamSynchronize(hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeStreamWaitEvent(hazeStream_t stream, hazeEvent_t event,
                                         unsigned int flags) HAZE_NOEXCEPT;

// Events: same shape as streams; no-op semantics today.

HAZE_API hazeError_t hazeEventCreate(hazeEvent_t *event) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeEventCreateWithFlags(hazeEvent_t *event, unsigned int flags) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeEventDestroy(hazeEvent_t event) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeEventRecord(hazeEvent_t event, hazeStream_t stream) HAZE_NOEXCEPT;

// Error handling. Mirrors CUDA's last-error pattern.

/* Returns the calling thread's most recent hazeError_t and resets it to HAZE_SUCCESS
 * (read-and-clear; a second consecutive call returns HAZE_SUCCESS unless a new failure
 * occurred in between). A successful call never clears a pending failure — "sticky"
 * semantics, matching cudaGetLastError; hazeDeviceReset() also clears it. */
HAZE_API hazeError_t hazeGetLastError(void) HAZE_NOEXCEPT;
HAZE_NODISCARD HAZE_API const char *hazeGetErrorString(hazeError_t error) HAZE_NOEXCEPT;

/* Returns the detail behind the calling thread's most recently recorded hazeError_t —
 * the text HAZE_DEBUG=1 would have printed to stderr for it. Most useful after
 * hazeGetLastError() returns HAZE_ERROR_INTERNAL, which itself only carries the generic
 * "internal haze error" text; this returns the underlying cause (e.g. which internal
 * invariant failed, in which function). Paired 1:1 with the code hazeGetLastError()
 * reports: a self-explanatory failure (e.g. HAZE_ERROR_INVALID_VALUE from a null-pointer
 * check) carries "" here, never an earlier, unrelated failure's text.
 *
 * Returns "" in three cases: the pending failure carried no detail; the message was
 * already read (this function reads-and-clears, mirroring hazeGetLastError() above, so a
 * second consecutive call returns ""); or nothing has failed yet on this thread. A
 * successful call never touches it — sticky, exactly like hazeGetLastError()'s own code —
 * so a message from an earlier, unread failure can still be pending after a run of
 * successful calls. hazeDeviceReset() also clears it.
 *
 * The returned pointer is valid until the next haze call on the calling thread (it
 * refers to thread-local storage that a later call may overwrite); copy it out before
 * making another haze call if it must outlive that call. Never throws. */
HAZE_NODISCARD HAZE_API const char *hazeGetLastErrorMessage(void) HAZE_NOEXCEPT;

// Point-wise polynomial arithmetic and scalar variants.

HAZE_API hazeError_t hazeAdd(void *dst, const void *src1, const void *src2, int mod_idx,
                             hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeSub(void *dst, const void *src1, const void *src2, int mod_idx,
                             hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMul(void *dst, const void *src1, const void *src2, int mod_idx,
                             hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeAddScalar(void *dst, const void *src, uint64_t scalar, int mod_idx,
                                   hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeSubScalar(void *dst, const void *src, uint64_t scalar, int mod_idx,
                                   hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMulScalar(void *dst, const void *src, uint64_t scalar, int mod_idx,
                                   hazeStream_t stream) HAZE_NOEXCEPT;

// hazeIsHalfModulus records the per-coefficient predicate dst_i = (src_i > q/2) ? 1 : 0,
// where q = moduli[mod_idx] (must be odd); dst is recorded under the program-wide aux
// prime the device generated at hazeConfigureDevice (the last chain entry). mod_idx
// naming the aux slot itself returns HAZE_ERROR_INVALID_VALUE.
HAZE_API hazeError_t hazeIsHalfModulus(void *dst, const void *src, int mod_idx,
                                       hazeStream_t stream) HAZE_NOEXCEPT;

// Number-theoretic transform (NTT) and its inverse.
//
// INPUT FORMAT: H2D bytes are recorded as evaluation form in natural order (the
// slot order hazeNTT produces, see ROOT) unless uploaded with
// hazeMemcpyMrpFormat(..., HAZE_POLY_FORMAT_COEFFICIENT), and a flushed result
// read back as an input keeps its op's form. A hardware target reorders
// evaluation-form inputs on load, so coefficient bytes recorded as evaluation
// are scrambled before hazeNTT.
//
// ROOT: a transform at modulus q uses the primitive 2N-th root psi that
// hazeFheParams::twiddle_generators names for q, else the minimal primitive
// 2N-th root of unity mod q (twiddle_count 0, the aux prime, or a prime outside
// the configured chain). Slot j of hazeNTT's output holds a(psi^(2*brv(j) + 1))
// mod q, brv reversing log2(N) bits, and hazeINTT inverts it with the same psi.
// That slot order is the natural order of INPUT FORMAT: the brv is part of the
// evaluation form itself, not the hardware reordering described there. The Mrp
// forms choose per residue. A replay target that transforms only with the
// minimal root refuses a trace carrying any other, and hazeFlush then returns
// HAZE_ERROR_INTERNAL. The target's reason appears on the replay driver's
// stderr; hazeGetLastErrorMessage reports only that the replay failed.

HAZE_API hazeError_t hazeNTT(void *dst, const void *src, int mod_idx,
                             hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeINTT(void *dst, const void *src, int mod_idx,
                              hazeStream_t stream) HAZE_NOEXCEPT;

// hazeAutomorph(_, k) records the eval-form Galois action f(X) → f(X^k): output slot i reads
// from input slot j where 2j+1 ≡ k·(2i+1) (mod 2N), and specific values of k give CKKS-style
// slot rotations. `index` (= k) must be odd in [1, 2N-1], which makes the action invertible —
// to permute in the opposite direction, pass the multiplicative inverse of k modulo 2N.

HAZE_API hazeError_t hazeAutomorph(void *dst, const void *src, uint64_t index,
                                   hazeStream_t stream) HAZE_NOEXCEPT;

// Multi-residue polynomial (MRP) variants of the pointwise / scalar / NTT / automorph ops
// above: each MRP value spans `base_len` separate haze allocations (one per residue), `dst` /
// `src*` are non-null arrays of `base_len` poly pointers, `base` is a non-null array of
// `base_len` ciphertext-modulus primes (the same primes passed in hazeFheParams::moduli),
// and scalar variants take a parallel `scalars` array with `scalars[i]` reduced (semantically)
// modulo `base[i]`. Each call records a single `mr_*` IR op that fans out to per-residue
// `sr_*` instructions inside niobium-fhetch.
//
// hazeAutomorphMrp applies hazeAutomorph's eval-form Galois action to every residue (see its
// comment above for the `index` convention and inversion rule). hazeRotAutomorphCoeffMrp is a
// distinct IR op (mr_rot_automorph_coeff) with distinct semantics: the negacyclic LEFT shift
// in coefficient form — `offset` in [0, N-1], output[i] reads input at (i+offset) mod N with a
// sign flip on wraparound since X^N = -1, equivalently multiplication by X^{-offset} in R_q.

HAZE_API hazeError_t hazeAddMrp(void *const *dst, const void *const *src1, const void *const *src2,
                                const uint64_t *base, size_t base_len,
                                hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeSubMrp(void *const *dst, const void *const *src1, const void *const *src2,
                                const uint64_t *base, size_t base_len,
                                hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMulMrp(void *const *dst, const void *const *src1, const void *const *src2,
                                const uint64_t *base, size_t base_len,
                                hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeAddScalarMrp(void *const *dst, const void *const *src,
                                      const uint64_t *scalars, const uint64_t *base,
                                      size_t base_len, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeSubScalarMrp(void *const *dst, const void *const *src,
                                      const uint64_t *scalars, const uint64_t *base,
                                      size_t base_len, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeMulScalarMrp(void *const *dst, const void *const *src,
                                      const uint64_t *scalars, const uint64_t *base,
                                      size_t base_len, hazeStream_t stream) HAZE_NOEXCEPT;

// hazeIsHalfModulusMrp records the per-limb predicate dst[i]_k = (src[i]_k > base[i]/2) ? 1 : 0
// (base moduli must be odd); every dst[i] is recorded under the program-wide generated aux
// prime. A base containing the aux returns HAZE_ERROR_INVALID_VALUE.
HAZE_API hazeError_t hazeIsHalfModulusMrp(void *const *dst, const void *const *src,
                                          const uint64_t *base, size_t base_len,
                                          hazeStream_t stream) HAZE_NOEXCEPT;

// hazeBroadcastAddMrp records dst[i]_k = src[i]_k + lift(operand)_k mod base[i]:
// `operand` is one single-residue polynomial lifted into every base prime by the
// centered modulus switch. Its ring p is the modulus haze recorded for the op that
// produced it (e.g. the hazeIsHalfModulus aux prime) or that its hazeMemcpyMrp upload
// declared; an operand uploaded by plain hazeMemcpy has none and is rejected - run it
// through a modulus-carrying op first. A base prime equal to p
// passes the operand through verbatim; on transport targets p must be
// bridge-synthesizable, i.e. a prime ≡ 1 mod 2*ring_dim. Non-zero `operand_in_range`
// asserts every coefficient is <= (p-1)/2 and below every base prime — unvalidated —
// and elides the lift, reusing the operand's residue verbatim at each base prime.
// That is valid for ordinary-form replay only: a hardware target holds every value as
// v*R mod p, so reusing the word at another prime is wrong however the operand was
// produced — a hazeIsHalfModulus mask included. Leave the flag zero to keep a
// recording portable across targets.
// Sub subtracts the lifted operand; Rsub subtracts src from it.
HAZE_API hazeError_t hazeBroadcastAddMrp(void *const *dst, const void *const *src,
                                         const void *operand, int operand_in_range,
                                         const uint64_t *base, size_t base_len,
                                         hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeBroadcastSubMrp(void *const *dst, const void *const *src,
                                         const void *operand, int operand_in_range,
                                         const uint64_t *base, size_t base_len,
                                         hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeBroadcastRsubMrp(void *const *dst, const void *const *src,
                                          const void *operand, int operand_in_range,
                                          const uint64_t *base, size_t base_len,
                                          hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeBroadcastMulMrp(void *const *dst, const void *const *src,
                                         const void *operand, int operand_in_range,
                                         const uint64_t *base, size_t base_len,
                                         hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeNTTMrp(void *const *dst, const void *const *src, const uint64_t *base,
                                size_t base_len, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeINTTMrp(void *const *dst, const void *const *src, const uint64_t *base,
                                 size_t base_len, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeAutomorphMrp(void *const *dst, const void *const *src, uint64_t index,
                                      const uint64_t *base, size_t base_len,
                                      hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeRotAutomorphCoeffMrp(void *const *dst, const void *const *src,
                                              uint64_t offset, const uint64_t *base,
                                              size_t base_len, hazeStream_t stream) HAZE_NOEXCEPT;

// CRT basis conversion (composite operations: ModUp, ModDown, generalised basis convert).
// Each operates on multi-residue polynomials whose component single-residue polynomials live
// in separate HAZE allocations: `src` is a non-null array of `src_base_len` input poly
// pointers, `dst` a non-null array of output poly pointers (length per the matching params
// struct's doc), and `params` carries the moduli bases and other scalar metadata only — never
// polynomial pointers.

HAZE_API hazeError_t hazeBasisConvert(void *const *dst, const void *const *src, const void *params,
                                      hazeStream_t stream) HAZE_NOEXCEPT;
// hazeBasisConvert with the centered conversion whatever hazeReplayConfig::reduced_noise says,
// as OpenFHE's rescale and bootstrap ModRaise always center (SwitchModulus).
HAZE_API hazeError_t hazeBasisConvertCentered(void *const *dst, const void *const *src,
                                              const void *params,
                                              hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeModDown(void *const *dst, const void *const *src, const void *params,
                                 hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeModUp(void *const *dst, const void *const *src, const void *params,
                               hazeStream_t stream) HAZE_NOEXCEPT;

// hazeModUpExact: hazeModUp's params (hazeModUpParams), shapes and validation, with exact base
// extension in place of fast base conversion, which is off by a small multiple of prod B_d. For
// each digit sub-base B_d, X_d is the unique integer in [0, prod B_d) whose residues on B_d are
// src's; the output at each prime r of src_base ∪ p_base is X_d mod r, so src itself at B_d's
// primes. Coefficient form in and out. hazeReplayConfig's reduced_noise does not affect it.
HAZE_API hazeError_t hazeModUpExact(void *const *dst, const void *const *src, const void *params,
                                    hazeStream_t stream) HAZE_NOEXCEPT;

// hazeModDownExact: hazeModDown's params (hazeModDownParams), shapes and validation, with the
// exact CRT floor division in place of fast base conversion, which can be off by a small integer. X
// is the integer in [0, prod src_base) whose residues on src_base are src's; the output at each q
// of src_base \ rescale_base is floor(X / P) mod q, where P = prod rescale_base. Coefficient form
// in and out. hazeReplayConfig's reduced_noise does not affect it.
HAZE_API hazeError_t hazeModDownExact(void *const *dst, const void *const *src, const void *params,
                                      hazeStream_t stream) HAZE_NOEXCEPT;

// Graph recording and execution mirror CUDA's graph API; every entry currently returns
// HAZE_ERROR_NOT_SUPPORTED.

HAZE_API hazeError_t hazeStreamBeginCapture(hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeStreamEndCapture(hazeStream_t stream, hazeGraph_t *graph) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGraphInstantiate(hazeGraphExec_t *exec, hazeGraph_t graph) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGraphLaunch(hazeGraphExec_t exec, hazeStream_t stream) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGraphExecUpdate(hazeGraphExec_t exec, hazeGraph_t graph) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGraphExecDestroy(hazeGraphExec_t exec) HAZE_NOEXCEPT;
HAZE_API hazeError_t hazeGraphDestroy(hazeGraph_t graph) HAZE_NOEXCEPT;

// Profiling / multi-device stubs.

HAZE_API hazeError_t hazeGetPerformanceCounters(void *counters) HAZE_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#endif /* HAZE_H */
