# rocketsmbd — Project Context

A from-scratch replacement for smbd in Rust. io_uring end-to-end: accept, recv,
send, file I/O, and zero-copy file→socket via linked splice SQEs. No tokio, no
thread-per-connection — one io_uring reactor per worker thread.

## Version

- Current: **1.4.1** (tag on the `release/1.4` maintenance branch, off v1.4.0: the #41 fix only); `main`'s Cargo.toml stays 1.4.0, and its next release is 1.5.0.
  Stable; config/wire-behavior backward-compatible across 1.x.
  `main` carries unreleased work since then: Kerberos (#31–#37), the `auth` key,
  the OpenSSL backend (#29) and optional NTLM (#30). See CHANGELOG `[Unreleased]`.
- Version locations: `Cargo.toml` (`[package] version`), `src/main.rs` (`VERSION` const via `env!("CARGO_PKG_VERSION")` — single source is Cargo.toml)

## Platform & Build

- **Target OS**: Linux only (io_uring). Kernel ≥ 5.15 required; ≥ 6.0 recommended
  (multishot accept + send_zc are probed and used when available; recv is oneshot).
- **Where work happens**: this checkout on stormcentral.g8.lo. **Never build here**
  and never `ssh root@` anywhere. Commit, `git push`, then `sc-build` (runs
  `cargo build && cargo test` on the build box); `sc-build 'cargo clippy --target
  x86_64-unknown-linux-musl -- -D warnings'` etc. for other commands. Scratch
  files go in `tmp/` (gitignored).
- **MSRV**: `main` declares `rust-version = "1.87"` (RustCrypto 0.11 generation, #23; `usize::is_multiple_of`). 1.4.x predates it.
- **Cargo features**: `ntlm` (default), `backend-rustcrypto` (default),
  `backend-openssl` (dynamic, FIPS), `kerberos` (dynamic, system GSS). `sc-build deploy/feature-matrix.sh` checks every feature set (#43); releases build the defaults.
- **How it ships**: not GitHub Actions (owner, 2026-10-06): `sc-build 'deploy/release-artifacts.sh vX.Y.Z'`
  (docs/RELEASING.md) builds from the tag static musl
  x86_64 + aarch64 binaries, `.deb` and `.rpm` (config at `/etc/rocketsmbd.toml`,
  systemd unit `packaging/rocketsmbd.service`, man page `docs/rocketsmbd.8`);
  `Containerfile` = `scratch` + static binary, config at
  `/etc/rocketsmbd/rocketsmbd.toml`. Also crates.io, COPR, and the distro
  packaging in `packaging/` (Fedora spec, `debian/`); see docs/UPSTREAM.md.
- **Ports**: SMB on TCP 445 only (`listen`, default `0.0.0.0:445`). No NetBIOS, no
  management/REST API. An opt-in HTTP health endpoint (`health_listen`, off by
  default; `GET /healthz`, src/health.rs) exists for stormd; the stormcos golden uses `127.0.0.1:9108` (9104 is stormblock-csi's).
- **A stormcos service component** (#46, registered via stormcos#149): `kind =
  "service"`, port 9108, `/healthz`, default features (ntlm); its registry config
  is a placeholder (guest off, read-only share at `/var/lib/rocketsmbd`) that
  rocketsmbd-operator (`smbop`) replaces. Request a golden after finished work with
  `stormcentral component build rocketsmbd --url http://stormcentral.g8.lo`.

## Architecture

```
main ─ config (TOML) ─ spawn N workers (SO_REUSEPORT), pinned to cores
each worker:
  io_uring ring (SQPOLL optional)
  ├─ accept on :445 (multishot on ≥6.0, else oneshot re-armed)
  ├─ per-connection: recv (oneshot, per-conn growable buffer) → NBT framing → SMB2 dispatch
  ├─ responses: send, or send_zc for batches ≥ 64 KiB
  ├─ lease-break mailbox: eventfd polled in the ring (cross-worker breaks)
  └─ READ data path (zero-copy, unsigned standalone reads ≥ 8 KiB):
       splice(file → pipe) → send(hdr, MSG_MORE) → splice(pipe → socket)
       (splice-first so the header carries the actual byte count; the pipe is
        sized to the advertised MaxReadSize so the splice never blocks)
       signed/encrypted/compound/small reads are buffered
```

One tx stream per connection (responses serialized; frame batching absorbs
client pipelining). Intra-connection concurrency was shelved (#12); scale-out is
multichannel. Full detail: docs/ARCHITECTURE.md.

- `src/main.rs` — CLI (`--config`, `--check`, `--version`), startup, worker spawn
- `src/config.rs` — TOML config (all keys + defaults; `deny_unknown_fields`)
- `src/uring.rs` — reactor: ring lifecycle, user_data encoding, accept/recv/send/send_zc, zero-copy read chain
- `src/smb2/mod.rs` — `process_frame`, header codec, compound handling, encryption/signing wrap, unit tests
- `src/smb2/handlers.rs` — command handlers (negotiate, session_setup dispatcher, tree, create, read/write, dir, info, lock, notify, ioctl, leases)
- `src/session.rs` — shared session registry (multichannel) + per-session handle table
- `src/lease.rs` — lease table + per-worker break mailbox
- `src/ntlm.rs` — NTLMv2; `src/spnego.rs` — SPNEGO/DER; `src/krb5.rs` — GSS acceptor + PAC read (`kerberos`)
- `src/authz.rs` — share access lists (TREE_CONNECT); `src/pac.rs` — PAC LOGON_INFO → SIDs
- `src/crypto.rs` — KDF/signing/AEAD API over `crypto_rustcrypto.rs` or `crypto_openssl.rs`
- `src/net.rs` — interface enumeration (multichannel advertisement)
- `src/health.rs` — opt-in HTTP `/healthz` (own std thread)
- `src/vfs.rs` — path sanitation, file ops, handle slab, directory snapshots
- `src/wire.rs`, `src/status.rs`, `src/log.rs` — wire primitives, NTSTATUS codes, logging

## Security posture (1.4)

NTLMv2 (+ Kerberos on `main`, unreleased), SMB2/3 signing, SMB 3.1.1 preauth
integrity, SMB3 encryption (AES-128/256-GCM/CCM). Guest allowed only when no
`[[user]]` exists (or `allow_guest = true`). **Authorization is per share**
(`read_only`, plus on `main` `valid_users`/`invalid_users`/`read_only_users`
with AD groups from the verified PAC, #40, `src/authz.rs` + `src/pac.rs`); I/O
runs as the server's Unix user (per-client identity is #53). Symlinks inside a share are followed even outside it.
No external security review yet (#39) — don't expose 445 to the public internet.
See SECURITY.md.

## Work Plan

### Phase 1 — mountable read/write server (v0.1.0)
- [x] Repo bootstrap: docs, scaffold, CI-less build check
- [x] Config + main + worker spawn
- [x] io_uring reactor: multishot accept, recv, send, close; user_data scheme
- [x] NBT framing + connection state machine
- [x] SMB2 header parse/build + error responses
- [x] NEGOTIATE (dialects 2.0.2–3.0.2; 3.1.1 + preauth integrity is phase 2)
- [x] SESSION_SETUP — NTLMSSP guest/anonymous
- [x] TREE_CONNECT / TREE_DISCONNECT
- [x] CREATE / CLOSE (files + dirs), handle table
- [x] READ — zero-copy splice chain (file→pipe→socket)
- [x] WRITE / FLUSH
- [x] QUERY_DIRECTORY (FileIdBothDirectoryInformation)
- [x] QUERY_INFO (basic/standard/network-open/fs info classes), ECHO, LOGOFF
- [x] SET_INFO (rename, delete-on-close, truncate, basic times)
- [x] IOCTL FSCTL_VALIDATE_NEGOTIATE_INFO
- [x] Wire-level integration test (negotiate→session→tree→create→write→read→dir)
- [x] cargo check + clippy clean on aarch64/x86_64-unknown-linux-musl
- [x] Release build: 772K static ARM64 musl binary; Containerfile (scratch)
- [x] Integration test on Linux (dev.g8.lo, Fedora 43 / kernel 6.17) against cifs.ko:
      mounts with vers=2.1/3.0/3.0.2 (guest), 100MB zero-copy read checksum-verified
      (~500 MB/s), 50MB write verified, mkdir/rename/delete/df all correct

### Phase 1 status: COMPLETE — released as v0.1.0 (2026-06-09)

(History: phase 1–5 integration runs were done on dev.g8.lo. Builds now go
through `sc-build` only — see Platform & Build.) Primary deploy target is
x86_64; ARM64 is also released.

### Phase 1.5 — write throughput (v0.1.1) — COMPLETE, released 2026-06-09
- [x] Frame batching: drain all complete frames per wakeup, accumulate
      responses in tx, single send; flush tx before a zero-copy READ
- [x] rx read-offset instead of copy_within per frame (compact only pre-recv)
- [x] MaxWrite/MaxTransact 4 MiB; MaxRead kept 1 MiB (readahead parallelism)
- [x] Re-benchmark vs samba: reads 5.8–6.2 GB/s (4.3×), writes ~900 MB/s (1.3×)
- [x] bench/bench.sh + docs/BENCHMARKS.md + docs/ARCHITECTURE.md

**Documentation policy: document as we go.** Every perf-relevant change gets
re-measured with bench/bench.sh and logged in docs/BENCHMARKS.md before
release; architecture changes update docs/ARCHITECTURE.md in the same commit.

### Phase 2 — auth & robustness (v0.2.0) — COMPLETE, released 2026-06-09
- [x] 1. Crypto module (SP800-108 KDF, RC4, HMAC-SHA256/AES-CMAC, NT hash) + vectors
- [x] 2. NTLMv2 verification + [[user]] db (password/nt_hash), allow_guest, KEY_EXCH
- [x] 3. SMB2/3 signing: verify requests, sign all auth'd responses; require_signing
- [x] 4. SMB 3.1.1: SHA-512 preauth integrity context + hash chaining + key derivation
- [x] 5. SPNEGO wrapping + NegTokenInit2 hint (Windows compat)
- [x] 6. IPC$ tree-connect stub (silences cifs IPC warning)
- [x] 7. Credit accounting (window clamp, charge tracking)
- [x] 8. LOCK: byte-range locks via OFD locks, all-or-nothing batch
- [x] 9. CHANGE_NOTIFY: async pend + inotify reactor + cancel/cleanup
- [x] 10. Oplocks/leases: grant-none posture (correct for phase 2)
- [x] 11. Integration verified on dev.g8.lo (cifs + smbclient); bench re-run; docs

Two bugs found and fixed during integration (see CHANGELOG): a use-after-free
crash on disconnect-during-notify (in-flight io_uring ops referenced freed
buffers — now teardown waits for completions), and a 3.1.1 signature
rejection (we only signed when the client set REQUIRED; auth'd sessions must
always sign).

### Phase 4 — SMB3 encryption (v1.1.0, #10) — COMPLETE
AES-128-GCM for SMB 3.1.1. Lifts the trusted-LAN limitation.
- [x] Crypto: AES-128-GCM seal/open, SMB3 cipher-key derivation, tests
- [x] SMB2 TRANSFORM_HEADER codec (wrap/unwrap, roundtrip test)
- [x] NEGOTIATE advertises AES-128-GCM; SESSION_SETUP derives c2s/s2c keys
- [x] process_frame decrypts inbound / encrypts outbound; encrypted reads buffered
- [x] `encrypt` config (require) + ENCRYPT_DATA flag; signing skipped for
      encrypted msgs but the SS response that enables it is still signed
- [x] Verified: cifs `seal` (md5 integrity) + Windows Server 2025 Encrypted=True
- [x] AES-256-GCM + AES-CCM (128/256) — done (#28); GCM e2e-validated, CCM unit-validated

### Phase 3 — throughput & scale (v0.3.0)
Goal: saturate high-speed NICs (target: fill 100GbE from a single client).
100GbE = 12.5 GB/s; a single TCP/core tops ~45 Gbps (our loopback single-stream
read). Filling the pipe requires spreading across cores = multiple connections.

Network reality (jumbo frames etc.): MTU is an OS/NIC setting, not app-level;
the app already does the things that matter (LARGE_MTU cap, 1 MiB reads/4 MiB
writes, zero-copy splice, TCP_NODELAY). Jumbo frames help real links via fewer
packets; document as a deployment knob (docs/TUNING.md).

Order:
- [x] 1. Measure multi-stream aggregate on loopback: 1 conn ≈ 45 Gbps, 4 conns
      = 100 Gbps (linear SO_REUSEPORT scaling). Single-client gap = multichannel.
- [x] 2. docs/TUNING.md: jumbo frames, TCP buffers, NIC/RSS, multichannel path
- [ ] 3. TCP send/recv buffer headroom on accepted sockets (high-BDP links) — not done (no SO_SNDBUF/SO_RCVBUF set)
- [x] 4. SMB3 multichannel: MULTI_CHANNEL cap, FSCTL_QUERY_NETWORK_INTERFACE_INFO,
      session binding (shared registry, per-channel signing). Single mount
      4.7 → 21.1 GB/s (169 Gbps), 4.5×. — released v0.3.0
- [x]    Server-side read-ahead (POSIX_FADV_SEQUENTIAL); lock-free read I/O.
- [x] 5. send_zc (MSG_ZEROCOPY) for the buffered send path (v1.2.0, #15).
      Registered buffers: not done (#14, waits on #19)
- [x] 6. multishot accept, SQPOLL (opt-in), worker core pinning (v1.2.0).
      Multishot recv: not done (recv stays oneshot)
- [x] 7. Intra-connection request concurrency — shelved after measurement (#12, docs/CONCURRENCY.md)
- [x] 8. SMB3 encryption — done (phase 4). Zero-copy signed/enc reads: infeasible over TCP (#11)
- [x] 9. Leases: R (v1.3.0) + RH (v1.4.0), default on. W closed as deferred (#27); breaks on WRITE, truncate, overwrite, rename, delete (#42, `main`)
- [x] 10. Cross-VM benchmark (Proxmox) + Windows Server interop (docs/BENCHMARKS.md, #21)
- [ ] 11. SMB Direct (RDMA) — designed (docs/SMBDIRECT.md), blocked on hardware (#19)

### Phase 5 — AD / Kerberos / FIPS (on `main`, unreleased) — COMPLETE
- [x] SPNEGO mechtype negotiation (#32), GSS acceptor + keytab (#33), session key → KDF (#34)
- [x] GSS error decoding + clock skew (#35), `auth` + `[kerberos]` config (#36)
- [x] `sec=krb5` e2e vs live KDC, incl. signing + seal (#37, `bench/krb5/e2e.sh`)
- [x] Pluggable crypto backend / OpenSSL for FIPS (#29), optional NTLM (#30)

### Open work (priorities in stormcentral)
- **Where we are (2026-11-19):** #83 closed (IPC$ pipes). Earlier (2026-11-07): #45 and #46 closed. #41 done: v1.4.1 published. #42 done on main; #40 closed; its live AD test is #62 (needs-owner). #39 closed (external review → #63, signing default in 2.0 → #64); #50/#51 closed.
- #92 P3 review finding 7c734e0afebc (src/smb2/handlers.rs `set_basic_info` hid EACCES/EPERM from futimens) — **closed (2026-11-21).** e9c477c: futimens only when the request sets an access or write time; its error is returned (ACCESS_DENIED); a request setting no time stays SUCCESS. Test `basic_info_reports_denied_times` (share symlink to root-owned /etc/passwd → EPERM). Verified at e9c477c on build VM sc-build-9355723796 (as stormbuild, kernel 7.3.4): feature matrix all six sets green (default 95/95), the test run alone passes, rocketsmbd-test short 11/11.
- #91 P1 review finding e9a13b1b8d28 (src/uring.rs linked zero-copy READ vs concurrent truncate) — **closed (2026-11-21).** The kernel fails a short splice's link (io_uring/splice.c `ret != sp->len` → req_set_fail), so the header + splice-out come back -ECANCELED; the old code then dropped the connection (no hang). Fix 33b6756: a short linked splice-in with a cancelled header finishes on the sequential path (real byte count or END_OF_FILE); a header that went out wrong (incl. a short header send) closes. Tests: `short_linked_splice_cancels_header_and_splice_out` (src/uring.rs), `read-while-truncated` (rocketsmbd-test short). Verified at 8bfc682 on build VM sc-build-a3417f0522 (kernel 7.3.4): feature matrix all six sets green (default 94/94), short suite 11/11, read-while-truncated 2692 READs over 427543 truncate cycles, connection kept. #94 (`sharemode::Reg` lacked Debug, from #90, broke the build) fixed in 8bfc682.
- #90 P1 review findings in src/smb2/handlers.rs — **in progress (2026-11-20):** 04f8dfbec22b SET_INFO checks the handle's granted access (`OpenFile.access`); b5f20ac6f51b CREATE enforces ShareAccess (`src/sharemode.rs`, `Srv.share_modes`, keyed by dev+ino); d2f790ab3e00 LOCK keeps a per-handle lock list (`OpenFile.locks`) so a failed request undoes only its own bytes. Tests: `set_info_requires_handle_access`, `create_enforces_share_access`, `failed_lock_keeps_prior_locks` (src/smb2/mod.rs), sharemode unit tests. Next: `sc-build deploy/feature-matrix.sh`, then close #90 and request the golden.
- #83 P1 IPC$ named pipes → irondirectory iron-rpcd (domain join) — **closed (2026-11-19).** `[ipc] backend` (Unix socket only: the preamble carries the session key) + `pipes` (default samr, lsarpc, netlogon); `src/pipe.rs` (backend, preamble v1, DCE/RPC message framing), `src/smb2/ipc.rs` (IPC$ CREATE/WRITE/READ/TRANSCEIVE/CLOSE, gate: non-guest + signed or sealed), reactor `OP_PIPE` POLL_ADD on a dup for pended reads. Spec: docs/IPC-PIPES.md, posted on irondirectory#53. Verified at 059cf51 on build VM sc-build-ba93d451d5: clippy --all-targets, all six feature sets green (default 88/88), `rocketsmbd-test` short 9/9 incl. `ipc-pipe-forward`. Not yet run with impacket/Windows or against iron-rpcd (irondirectory#53, stormcentral#465).
- #86 P-1 no stubs — **closed (2026-11-18):** verified on a build VM at 78b7b03 (`sc-build deploy/feature-matrix.sh`, job e9f896669d: all six feature sets clippy + tests green, default 80/80).   the one marker was the `src/ntlm.rs` note that MIC was unchecked. Implemented: keep the exact NEGOTIATE/CHALLENGE bytes in `PendingAuth`, and when the client's MsvAvFlags says a MIC is present, check HMAC-MD5(ExportedSessionKey, NEG‖CHAL‖AUTH with MIC zeroed) on first auth and on channel binding; a bad or missing MIC → LOGON_FAILURE / ACCESS_DENIED.
- #87 P1 no stubs (a missing-features list in docs/OPLOCKS.md) — reworded to state the lease behavior the code has (W dropped, no directory leases, v2 epoch echo/+1 on break, no durable contexts); TUNING.md/SMBDIRECT.md and two handler comments likewise. **Closed (2026-11-19):** verified at 70a0819 (`sc-build deploy/feature-matrix.sh` on build VM sc-build-ff62c2eb8a: all six feature sets clippy + tests green, default 80/80); repo-wide grep for the stub markers is empty.
- #88 P1 no stubs (a missing-feature line in docs/SMBDIRECT.md) — **closed (2026-11-19):** the marker went in 70a0819 (with #87): status line now "design only (#19); rocketsmbd has no RDMA transport". Nothing advertises RDMA (`IF_CAP_RDMA` in src/net.rs is never set on an advertised interface). Verified by the same feature-matrix build.
- #89 P1 no stubs (docs/TUNING.md list header, swept at b3910f1) — the header was already reworded to "Not used:" in 70a0819 (#87). Also reworded the RSS-queue pinning sentence, which wrapped the marker across two lines. Added `deploy/check-stubs.sh` (copied from stormcentral) and run it from `deploy/feature-matrix.sh`, so the build now refuses markers. **Closed (2026-11-19):** verified at 25c8aa8 (`sc-build deploy/feature-matrix.sh` on build VM sc-build-b97913293a: all six feature sets clippy + tests green, default 80/80, stub-marker step ok).
- #41 P1 — **done (2026-10-06).** Shipped config fixed + guard test on main and `release/1.4`; **v1.4.1 published** on GitHub releases (static musl x86_64/aarch64, .deb, .rpm, src.rpm, SHA256SUMS.txt), built from the tag by `deploy/release-artifacts.sh` on a fresh build VM (`SC_BUILD_VM=1`; dev had no free slot). crates.io/COPR/Debian: only if the owner asks.
- #42 P1 lease breaks — **done on `main` (2026-10-06, e6eb9ed)**: truncate, overwrite,
  rename (source + replaced target) and delete now break other keys' leases;
  process_frame test, sc-build 61/61. Not re-run against live cifs/Windows mounts.
- #39 — **closed (2026-10-06).** Self-review (docs/SECURITY-REVIEW.md) + fixes; owner's decisions carried out on `main` (48a3691): guest off by default with Kerberos, `require_signing` unset warns (default true in 2.0 = #64), packaged unit runs as the `rocketsmbd` sysusers user with only CAP_NET_BIND_SERVICE (BREAKING for upgrades: share trees must be accessible to it, README "Service user"). External review before a public offering = #63.
- #40 — **closed (2026-10-06)** per the owner's decision: share access lists + PAC group SIDs on `main`, re-verified on fccbc97. Live AD-group test is #62 (needs-owner: dc1.ad.g8.lo unreachable, AD keytab + test users by gist).
- #53 P2 per-client file identity (idmap + fsuid / io_uring personalities)
- #43 — **closed (2026-10-06):** `sc-build deploy/feature-matrix.sh` = clippy + tests for all six feature sets, musl clippy, aarch64 check, fuzz crate (verified 0adc386 on a build VM). #44 — **closed (2026-10-06):** `test/` = `rocketsmbd-test` (short 6, medium 13, long + waves) verified on build VMs; found + fixed the unsigned LOGOFF reply and send_zc ENOMEM drops. First on-node run via `stormcentral test run` = #66 (blade power-off window); writeback stall finding = #67.
- #46 — **closed (2026-11-07):** registered by stormcos#149 (health on 127.0.0.1:9108). Golden `registry/rocketsmbd:63356b3f370c` (896b0ab) is in the published **stormcos 12.74** as a carried, not-started member next to smbop (stormoptions starts them). The `rocketsmbd-test` short suite passes 8/8 on server7, C2NR0Q2 and pvetest1 at 896b0ab. Not yet seen: an `SMBServer` pod run from the golden by the operator. That is rocketsmbd-operator#1's end-to-end, and the option is disabled by default.
- #47 — **closed (2026-10-06):** SMB1-only clients get SMB1 DialectIndex 0xFFFF and the connection closes (`FrameAction::RespondClose`); SMB2-offering SMB1 negotiates still get the wildcard. Not replayed against the real X9 BMC.
- #38 — **closed (2026-10-06):** multi-leg Kerberos (`GssAcceptCtx` in `ChannelState.krb_pending`); live-KDC test `deploy/krb5-local-test.sh` (single-leg raw/SPNEGO, DCE multi-leg, bad leg) green in all kerberos builds. `bench/krb5/e2e.sh` (root + lab KDC) not re-run.
- #45 — **closed (2026-11-07):** `[kerberos].realm` names the acceptor principal (`<spn>@<realm>`, imported as a krb5 principal name; unset = hostbased as before), 19a1ce1. Verified on a build VM at 896b0ab: `sc-build 'deploy/feature-matrix.sh && deploy/krb5-local-test.sh'` — all six feature sets clippy + tests green, `realm_qualifies_acceptor_principal` (right realm logs on; wrong realm → LOGON_FAILURE) passes in all three kerberos builds.
- #22 P3 Fedora review (RHBZ #2488339) — **our side done (2026-10-07):** the review pair is `rocketsmbd-1.4.1-2.fc43.src.rpm` (on the v1.4.1 release) + the spec at `release/1.4` fd892d4; it passes `packaging/verify-srpm.sh` (spec URL == SRPM spec, Source0 == GitHub archive, Provides == vendored, offline rebuild + %check, rpmlint 0/0). Owner approved this plan (2026-10-09); re-checked 2026-10-10 and 2026-11-07: pinned spec/SRPM/COPR URLs all 200, bug still shows only the June comments (NEW, unassigned), so §0 + the Rust SIG ping (§2) are still the owner's to post — parked as a `wait-owner --action` to-do card (2026-11-07), not a decision. Build review SRPMs with `packaging/review-srpm.sh <tag> <spec-commit>`. Waiting on the owner's hands (to-do card): post the update comment (docs/fedora-submission.md §0) on the bug and get a Rust SIG sponsor. Next spec bump (1.5.0) must regenerate Provides/License (optional openssl/gssapi-sys trees get vendored; RustCrypto 0.11 on main dropped subtle, so BSD-3-Clause likely goes) — docs/UPSTREAM.md.
- #23 P3 Debian (ITP + debcargo) — **owner decided (2026-10-09): wait for sid's RustCrypto transition, then unbundled dh-cargo, upload 1.5.0.** Transition has settled (2026-11-07: new generation in sid + forky). `main` is ported to RustCrypto 0.11 (merged from `deb-rustcrypto-0.11`; all six feature sets green in `deploy/feature-matrix.sh`; AEAD output pinned by OpenSSL-EVP known-answer vectors). Still missing in Debian: `rust-cmac` 0.8.0 (sid has 0.7.2) with its `rust-dbl` 0.5.0 (sid has 0.3.2), and a new `rust-ccm` 0.6.1, both via a debcargo-conf MR (needs the owner's salsa account). Verified on main 0ae4237 (feature matrix + `packaging/debian-build.sh`: lintian 0 errors, only the vendored-DLL + no-ITP warnings left). Parked as a `wait-owner --action` card for the debcargo-conf MR. Then release 1.5.0, switch `packaging/debian/` to dh-cargo with system crates, and file the ITP and find a sponsor (both need the owner's Debian identity). docs/UPSTREAM.md "Route".
- #27 — **closed as deferred (2026-11-07),** the owner's decision of 2026-10-09 (the master's recommendation). R (v1.3.0) and RH (v1.4.0) shipped and were validated on cifs and Windows; breaks on all conflicting ops are #42. Write-caching (W/RWH) is not built: it needs break-with-ack, an awaiting-ack lease state and STATUS_PENDING + replay across workers. Reopen #27 if a write-heavy, high-latency workload shows up.
- #14 P3 registered buffers — **queued after #19 (2026-10-07):** registered files assessed and not planned (fds are also used by plain syscalls, so it only saves fdget/fdput per SQE; docs/TUNING.md); registered buffers wait on SMB Direct's MR design.
- #19 P3 SMB Direct — **parked behind stormcos#914 (2026-11-10),** per the owner's decision of 2026-10-09: no Soft-RoCE bed. Wait for RoCE on the X9 blades' ConnectX-3 under stormcos. stormcos#914 (the verbs stack: mlx4_ib, rdma_cm, /dev/infiniband, libibverbs) follows stormcos#211. Then #14 first, then the transport phases (docs/SMBDIRECT.md).

## Testing

- Via `sc-build` after pushing: `cargo test` (default), and for feature work
  `sc-build 'cargo test --features kerberos'`,
  `sc-build 'cargo test --no-default-features --features "backend-openssl kerberos"'`.
- `cargo clippy --target x86_64-unknown-linux-musl -- -D warnings`; `cargo check --target aarch64-unknown-linux-musl` (what CI runs).
- Protocol unit tests are OS-independent (drive `process_frame`); only uring/reactor is Linux-gated.
- Integration: `bench/` host scripts (cifs mount, Windows, krb5 e2e, stress/soak) — see docs/TESTING.md.
- Test container (stormcos standard): `test/` → `sc-build 'test/build.sh && ROCKETSMBD_BIN=test/out/rocketsmbd test/out/test <short|medium|long>'`; on nodes via `stormcentral test run rocketsmbd <suite>`.
