# Inventory of the protections in `ai-link-codex-task`

Read in full: `ops/codex-worker/ai-link-codex-task` (7839 lines, worktree at db151776). Compared with
`SPEC-NODE-OWNED-ATTEMPTS.md` (second draft). Line numbers refer to that commit. Helpers were read only where a check
lives in them: `host_git.py`, `provider_watchdog.py`, `codex_records.py`, `ai-link-verify-capability`, and parts of the
relay, `pro_retention.py`, `live_supervisor.py`, `engine.py`, `codex_pro.py`. The internals of the capacity helper, the
restore helper, `pro_salvage.py`, the Claude boundary and `linux_node_sweep.py` were **not** inventoried; rows name them
only as callees.

## How to read the table

- **Reason**: where the harm in column 3 comes from. `C` comment in the code, `T` test, `H` commit message,
  `I` inferred by me. What the check *does* was read in the code for every row; only the *why* can be `I`.
- **When**: `pre` preflight, `imp` import/export of the base, `prep` prepare, `rst` restore, `front` start before
  detaching, `det` detached worker, `poll` status and manifest, `res` manifest/chunk/get, `can` cancel, `cln` cleanup,
  `tmr` local recovery timer, `hlth` health.
- **Times**: for one ordinary task that succeeds first time. `every` = each remote command (about 30 per task
  according to ARCHITECTURE-REVIEW.md). Counts are read from the code paths, not measured.
- **Place**: `C-offer` center before the offer; `N-accept` node at acceptance; `N-launch` node before launch;
  `SUP` supervisor; `N-seal` node at sealing; `C-result` center at acceptance of the result; `N-release` node when it
  deletes; `drop` not needed. `N-release` was not in the requested list; the cleanup checks fit nowhere else.
- `(gap n)` = not covered by an invariant today, see part 4.

## 1. The checks

### 1.1 Transport, installation, identity of the node

| # | Check (function, lines) | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| A1 | Tokens of the forced command match a fixed charset, no quoting or expansion (4853-4867) | Text from the caller becomes shell syntax or a path | C T | every verb | every | drop for tasks: the node opens the connection and reads JSON. The same rule belongs to the center's forced command for the node key |
| A2 | Form of task id, attempt 1-5, project, sha, mode, repository identity (345-353, used in each verb) | A crafted id becomes a path outside the task root, or an option of Git | T | every verb | every | N-accept, once, on the stored offer; C-offer as well |
| A3 | Installation profile read through root-owned directories without symlinks; mode, one link, size (192-241 private; verifier `read_trusted_file` public) | An executor-writable profile redirects state, signers or projects | T | every verb | every | N, once at daemon start and on change |
| A4 | Runs as the named non-root user (270-276, 297-301) | Files owned by the wrong user; provider with root rights | I | every verb | every | N at start |
| A5 | Fixed `PATH`, `LC_ALL`, `umask 077`, bus address, capacity variables unset (48-50, 155-186, 304-305) | sshd or caller environment selects other programs, limits or locale; digests of `ps lstart` differ between locales | T C (locale: I) | every verb | every | N at start; SUP for its children |
| A6 | Paths, model limits and helpers are constants, no environment overrides (108-151) | The executor account redirects the root-owned boundary | T | every verb | every | N at start |
| A7 | Installed package: root-owned, not writable, no symlink, regular, one link; `MAX_CHANGED_PATHS == 4096` (`check_package` 3882-3921) | Old or replaced code judges the result; center and node disagree about the path limit | T C | pre front hlth (det on public Linux) | 3-5 | N at start; the limit becomes part of the protocol version |
| A8 | State directories: owner, type, not a symlink, 0700; the shared Claude login keeps its ACL through a lock (`private_state_dirs` 4774-4791) | Another account reads tasks; `chmod` during a run clears an ACL mask and breaks a running attempt | C | every verb | every | N at start; the ACL case also N-launch for Claude (gap 13) |
| A9 | Maintenance verbs only from local argv, never over ssh (4793-4804, 4818-4843) | A remote caller triggers sweeps or expiry | C | tmr | 0 | N: internal functions, not reachable from `sync` |
| A10 | Codex and its code-mode helper come from one release (3942-3956) | Every tool call of the model may fail with BrokenPipe | C H (d04fbded) | hlth | 0 | N readiness, keyed by file identity |
| A11 | Binary identity checked before and after a cached version probe (3966-3995) | A probe that raced an update is remembered as the version of another binary | C T | hlth | 0 | N readiness cache |

### 1.2 Principal, signed capability, grant, profile, model

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| B1 | Signature against pinned signer and principal, bound to provider, host, endpoint, verb, all operands, payload digest, task, attempt, lifetime (`verify_capability` 287-295, called in every verb; `verify()` in the verifier) | Any holder of the ssh key starts, reads or deletes any task | T C | every verb but health | every; a managed `start` twice in the endpoint (front, det) and twice more in the relay | N-accept once, over the whole packet. Commands (cancel, release, discard) need their own proof (gap 6) |
| B2 | Signer file unchanged during verification (verifier, `verify`) | The key set is swapped between open and use | T | as B1 | as B1 | N-accept |
| B3 | Authority floor: epoch, authority id, exact signing key, retired keys (verifier `check_authority_epoch`) | After a restore, a fenced old center with a working key and network path still drives the node | C (long docstring) | as B1 | as B1 | N-accept, and for every command. The spec has only "generation" (gap 6) |
| B4 | Wrong or unknown claims refused; the endpoint must opt in to claims it can enforce (`--check-*` flags) | A signed restriction (test policy, node profile, salvage) is silently ignored by an older node | C T | as B1 | as B1 | N-accept (gap 7) |
| B5 | Token never logged, only its sha256 enters the receipt (4872, 6597) | Live authority lies in logs and results | C T | front det | 2 | N-accept |
| B6 | Profile against mode: apply only writes, investigate only reads; Spark only in its own profile (76-107, 4973-4978, 6035-6052) | A read grant is used to write, or a model runs outside its approved profile | T | pre front det | 3-4 | C-offer; N-accept repeats it from the signed packet |
| B7 | Mode, profile, model written once per attempt and compared (`bind_value` 3773, 6111-6113, 6339-6341) | A retry of the same attempt runs another model or mode | T | front det | 2 | covered: invariants 1 and 2 (one packet hash) |
| B8 | Node isolation profile and its digest agree with the signed ones (`checked_node_profile` 314-330, 4990, 6066-6076) | Work approved for "strict" isolation starts under other settings | C | pre front det (Linux) | 3 | N-accept and again N-launch, because settings may change while the attempt waits |
| B9 | Model exists in the catalog of the exact CLI; three answers: yes, no, could not be read (355-552, 5026-5033, 6150-6160, 6450-6455) | A task fails after start; or a temporary failure is taken for "no such model" and becomes final | C T | pre front det hlth | 3, cached 60 s | N readiness, reported in `sync`; N-launch. "Unknown" is a pause, never a refusal |
| B10 | Cache of B9 bound to CLI identity, account home, settings; dropped after a failed run; the probe has a bounded lock (384-428, 519-545, 6825) | Another CLI version overwrites the shared cache; one hung probe holds all starts | C T | as B9 | as B9 | N: one cached value in memory, same keys |
| B11 | CLI version and model on the Linux allow list, probe limited to 10 s (`verify_catalog` 4043-4051) | An unsupported CLI is started | I | pre det hlth | 2 | N readiness |
| B12 | Test policy line equals the signed one, stands in the broker's slot, occurs once before the task text (`test_policy_matches` 1072-1095, 6077-6083, 6211, 6428) | Task text imitates or cancels a policy; an old node ignores it | C T | front det | 2 | C-offer builds it as a field, N-accept checks. The text search can go when the packet is structured |
| B13 | Execution policy: exactly one, only before the text delimiter, exact keys, task, base, branch, one commit, no merge (`assess_write_worktree` 2388-2413); Claude also hashes the packet again | Task text supplies its own scope | I | det tmr can | 1-3 | N-accept as signed fields. The rule "nothing after the delimiter is policy" must stay for prompts |
| B14 | Packet: 1 byte to 512 KiB, one extra byte read, digest equals the signed one; again before launch (6170-6210, 6258-6271, 6416-6429) | A truncated or replaced prompt runs under the approval of another | C T | front det | 2 | N-accept (hash of the stored offer); N-launch once more, because the file lay on disk |
| B15 | Managed launch: filtered by the root relay, marker binds launch hash to prompt hash (1097-1099, 1129-1151, 6176-6201, 6242-6270) | The family token reaches the prompt or the disk; a retry gets another prompt | T C | front det | 2 | N-accept, if a node process holds family rights. The two hashes stay two fields |
| B16 | Token files removed, with checks on the file, before the final record is visible (`remove_managed_launch_files` 1101-1127, 3472-3476, 4603-4606) | Someone sees "done" while delegation authority still lies on disk | C | det can cln | 2-3 | N-seal: revoke first, then seal (gap 5) |
| B17 | Capacity class `partner` only from the signed claim, never from text or repository name (6482-6488) | A partner's work uses the owner's places | C | det | 1 | N-accept (signed field), N-launch |
| B18 | Detached worker refuses to run under `SSH_ORIGINAL_COMMAND` (6334) | The worker stays in the ssh session | I | det | 1 | drop |
| B19 | Astra launch recorded, helper must work (6648-6658) | Only a log line is lost; the model quota was removed | C ("diagnostics; no quota") | det | 1 | drop as a condition; the center's audit has it |
| B20 | `acceptance_token` and plan digest bind every later record to this acceptance (6590-6647) | A result of another acceptance of the same attempt is adopted | T | det, compared at the center | 1 | covered by packet hash plus node instance; the plan digest becomes the packet digest |

### 1.3 Commit, base, Git

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| C1 | Repository identity of the checkout equals the approved one (5025, 5324-5326, 5836-5838) | The right commit id is served from, or imported into, another project | T | pre imp | 2-3 | N-accept |
| C2 | Base present with its **complete** closure; nothing is fetched (`base_facts`; 5195-5200) | The model starts in a broken tree; the node reaches the network | C | pre prep | 2-3 | N-accept, once per base; then only existence |
| C3 | Base within limits: checkout of 100 000 entries and 1 GiB, history of 4 GiB unpacked, 128 MiB per object; before checkout and again on the written tree (720-726, 903, 923-927, 5202, 5268-5271) | A checkout fills the disk | H (d9dc1a19) T | pre prep det | 3-4 | N-accept (objects), N-launch (written tree) |
| C4 | Import: signed byte count and digest, one extra byte refused, deadlines for receiving and verification, no project lock while receiving (5310-5323, 5552-5588) | Truncated, extended or stalled source; one stalled sender blocks the project | C T | imp | 0-1 | N-accept, wherever the base arrives (gap 3) |
| C5 | Pack limits before `index-pack` inflates (`check_pack_limits`) | A small pack inflates without bound | C T | imp | 0-1 | N-accept (gap 3) |
| C6 | Quarantine store; object set equals exactly "base minus what we have"; the advertised commit is an ancestor (5608-5690) | Foreign objects enter the owner's repository | T C | imp | 0-1 | N-accept (gap 3) |
| C7 | HEAD, index and working tree of the registered checkout unchanged; publication under a project lock; existing pack files compared (5470-5480, 5509-5539, 5692-5713) | The owner's checkout moves, or a concurrent import damages it | T | imp | 0-1 | N-accept; one process turns the lock into a queue, the comparison stays |
| C8 | Quarantine ref written only if absent or equal, never symbolic; receipt after everything else; import and cleanup exclude each other (5541-5550, 5714-5760, 7183-7192) | The base is collected as garbage before the start; a crash claims an import that did not happen | C T | imp cln | 0-1 | N-accept: a ref per attempt until release (gap 3) |
| C9 | `export-base`: ancestry proven, size limit, 1800 s deadline, checkout unchanged (5780-5896) | Unapproved local history leaves the machine; a stalled reader holds Git | T C | imp | 0-1 | the spec has no place for it (gap 12) |
| C10 | Lazy project created in a staging directory and renamed, only for names `p-*` (650-683) | A half-made repository is taken for a registered one | H (d3d8c969) | pre | 0-1 | N-accept |
| C11 | Project root is not a symlink and has a real `.git` directory (679-681, 7070) | Work escapes the projects root | C | every verb | every | N-accept; N-release |
| C12 | Trusted Git: no global, system or attribute config, no prompts, protocols, lazy fetch or replace objects (`trusted_git_env` in `host_git.py`) | Settings or replace refs change what Git reports; Git opens the network | C | every Git call | tens | N, everywhere |
| C13 | Git on a tree the model could write: private view, config parsed against a list of safe keys, exact alternates, no redirected directories, regular `.gitattributes`, scratch outside the tree and outside temp (`run_task_git`; endpoint `task_git` 685-695) | **The model writes `core.fsmonitor` or a filter into its `.git`, and the node executes it outside the sandbox** | C (module header) | det tmr can cln | 10-20 | SUP, N-seal, N-release (gap 2) |
| C14 | Attempt has its own Git directory; the registered store is only read, through one alternate; Claude gets a copy of the closure (614-618, 5239-5253) | The model writes refs or index of the owner's repository, or cannot commit inside the sandbox | C H (ae052660) | prep | 1 | N-launch |
| C15 | Hooks off, no signing, fixed author, `precomposeunicode` copied from the source (5249-5263) | A commit of the model runs hooks or waits for a signing key; accented names look changed on macOS | H (a6b8fd68: baseline); rest I | prep | 1 | N-launch |
| C16 | Review tree: detached at the exact base, only entries in the scope plus instruction files, no write bit, scope from the header only, no symlink followed (744-936) | The review reads another commit; task text widens what is shown | C | det | 1 | N-launch |
| C17 | Claude review with an unresolvable or ambiguous scope refuses instead of showing everything (779, 805-811, 859-866, 912-917) | The model sees files outside the grant | C | det | 1 | C-offer (JSON scope only), N-launch |
| C18 | Registered checkout has the same digest before and after a read-only run (`review_source_snapshot` 728-739, 6460-6468, 6899-6905) | Unknown. In effect any change by the owner during a review fails the review | **unknown**, question 3.1 | det | 2 | open until the question is answered |
| C19 | Review tree still at its base and clean after the run (6906-6913) | A write past the read-only sandbox stays unseen | I | det | 1 | N-seal |

### 1.4 Paths, ownership, durability

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| D1 | All paths derive from task and attempt; a retry never adopts an earlier tree (602-629, 5207-5240) | A retry cleans or mixes the work of attempt n-1 | C | every verb | every | N-accept |
| D2 | Attempt directory bound to project and payload by an exclusive link; every verb compares (`bind_identity` 3672, `assert_identity` 3753) | Another payload reads or cancels an old attempt | T | every verb | every | covered: invariants 1 and 2, as rows |
| D3 | Tree owner file, isolated-repository marker and baseline agree with task, attempt, payload, base, branch (5209-5232, 7295-7300) | After a crash a foreign or half-made tree is used | T | prep rst cln | 2-3 | N-launch and N-release: a row in the database plus device and inode |
| D4 | Files written aside, synced, renamed, directory synced (1244-1260 and in most writers) | After power loss a file exists without its content, or a result disagrees with its hashes | T | all writers | tens | N: SQLite for records; by hand for the marker, the seal, artifacts |
| D5 | Records that may exist once are published by `link(2)` (3596-3670) | Two writers overwrite each other | T C | front det can | 5-8 | drop for records (transactions); keep for the marker (invariant 3) |
| D6 | No symlinks, regular type, one link, own uid, size bound, same inode before and after reading, for files in reach of the model (2118-2137, 2236-2272, 2854-2891, 5386-5447) | The model lays a link to a secret, a FIFO or a growing file, and the node copies it or blocks | T I | det res cln | many | SUP, N-seal (gap 2) |
| D7 | On Linux a verb holds a shared lock against the daily sweep (4880-4895) | The sweep deletes beneath a running verb | C H (e13368a4) | every (Linux) | every | drop as a lock: one process does both. The rule "no expiry while an attempt is open" stays |

### 1.5 Environment and sandbox of the provider

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| E1 | Two allow lists build the environment, nothing else is inherited (1286-1296, 1935-1968) | Tokens, `PYTHONPATH` or keys of the service reach the model | T (list); I | det | 2 | SUP (gap 4). More important in a resident node, which holds more secrets than one command did |
| E2 | Task and socket variables only for a managed launch (1962-1964) | An unmanaged model finds a delegation address | I | det | 1 | SUP |
| E3 | Live launch only from the installed package root, `python3 -I` with an explicit path (1965-1968, 1994-1999) | The model's tree supplies Python modules to the supervisor | T | det | 1 | SUP, N |
| E4 | Sandbox arguments: profile, own `.git` and one relay directory writable, user configuration ignored, no approvals, network setting only for the relay socket (2000-2035; live path in `live_supervisor.py`) | The model edits the owner's checkout or widens its rights; or cannot reach its relay | C T | det | 1 | SUP. The spec's test per profile must use exactly this list |
| E5 | Helpers limited to 3, Vitest to 2 workers, nice 5 (1944-1956, 2001, 2008) | One task takes all cores | H (c2bea8b5) T; nice: unknown, 3.7 | det | 1 | SUP |
| E6 | Private npm cache per attempt, shared archive never writable, seeding optional with 15 s (1969-1991) | One task poisons the dependencies of others; a cache fault fails a task | C T | det | 1 | N-launch |
| E7 | Linux: scope in a slice with memory, task and CPU limits, slice values verified before a start (2036-2047, 3840-3858) | One model exhausts a small host; a changed unit is unnoticed | I | pre front det hlth | 3 | N readiness; SUP starts the scope |
| E8 | The finalizer gets no relay, agents, live input or original task text (1908-1913, 3311-3343) | A second model continues the task, delegates, or follows an instruction hidden in a path | C T | det | 0-1 | SUP (gap 1) |
| E9 | The provider stops itself before any work until its identity is stored and a place is held; if either fails it is killed (1924-1926, 1876-1892, 6704-6801) | Work runs that nobody can find, stop or count | C T | det | 1 | mechanism: drop. Rule to keep in SUP: nothing of the model runs before marker, identity and place exist |
| E10 | The relay binds the exact PID, start, common ancestor and audit session; the path is a socket with mode 0600 (6713-6782; relay `_register_value`) | Another process of the same account speaks as this task | C | det | 1 | N: the supervisor registers its own tree; the peer check stays (gap 4) |
| E11 | Provider login files are not touched, not even their metadata (391-393) | Account data leaks into caches and logs | C T | all | - | N, everywhere |

### 1.6 Resources and capacity

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| F1 | Free disk at least 10 GB (Darwin) or 4 GB (Linux); a refusal starts a cleanup (3805-3810, 3834-3838, 5019-5023) | A model or a result dies in the middle of a write | T (behaviour); harm I | pre front det hlth | 3 | N-accept, N-launch; extends the spec's reserve |
| F2 | Memory floor of the node, same source for health and admission (3812-3832) | Health says "free", the start is refused; or the host swaps | T | pre front det (Linux) | 3 | N readiness and N-launch, one function |
| F3 | A resource refusal of the front is an answer, not a stored failure (6141-6148) | A pause of the host counts as an attempt; two tasks were lost that way on 27.12 | C, ARCHITECTURE-REVIEW | front | 1 | covered: invariant 10 |
| F4 | One pool for Codex, heavy jobs and reviews, first come first served, with memory pressure (1860-1874, 6489-6510) | The node counts only its own attempts and overloads the host together with `heavy` | H (c2bea8b5) | det | 1 | N-launch (gap 8). "Its own capacity" in the spec does not say this |
| F5 | The place is held until the whole tree is gone; uncertain cleanup keeps it (1774-1787) | Places are free on paper while old processes still run | C T | det | 1 | N: the place depends on the end of the tree (gap 8) |
| F6 | Waiting for a place has its own deadline (24 h) and costs no run time (121, 1610-1621, 4360-4369, 6659-6661) | A long queue eats the time of the model, or a task waits for ever | T C | det tmr | 1 | N-launch, invariant 11. **Conflict with the 10 minutes, gap 9** |
| F7 | Place released while the model waits for an answer, claimed again before the next turn (`live_supervisor.py` 296, 414; the watchdog knows both phases) | Unanswered questions block the host, or an answer starts a turn without a place | C | det | 0-n | SUP (gap 8) |
| F8 | A finalizer after a crash compares the lease with owner, PID, boot and start, else claims anew (3388-3408) | It runs without a place, or on the lease of another | C | det | 0-1 | N: a row; drop the comparison of four files |

### 1.7 Process identity, locks, time limits

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| G1 | A process is PID + boot + start time (1160-1194, 1209-1214) | A reused PID is taken for the task | T | all but `res` | tens | SUP and N. Needed for every signal (gap 10) |
| G2 | An unreadable identity permits no signal, takeover or deletion (1196-1207, 1623-1651, 4259-4269, 4370-4381, `expire_provider`) | One failed `ps` kills a stranger or deletes beneath a living model | C T | poll can cln tmr | several | N and SUP (gap 10) |
| G3 | The group is signalled only after PGID = PID is proven (1216-1242, 6682-6703) | The signal hits the runner's own group | C T | det can | 1 | SUP creates the group itself; the proof stays |
| G4 | TERM, wait, identity again, KILL (4281-4307, 4408-4412, 6820-6822, watchdog 10 s) | The model cannot finish a write, or KILL hits a new process | C | det can tmr | 1 | SUP (gap 10) |
| G5 | Children are stopped also after a normal end (6819-6822; capacity helper for others) | A detached child outlives its task and can change the tree while it is judged | C | det | 1 | SUP before N-seal. The group kill misses a child that called `setsid`; see gap 11 |
| G6 | Limit without progress 2700 s; progress = output or state; a question has its own deadline; the finalizer has a fixed 900 s (4313-4355, `provider_progress_delay`) | A hung model holds a place for ever, or a slow but working one is killed | T; numbers unknown, 3.2 | det | timer | SUP (gap 9). The spec limits waits, not a running model |
| G7 | Backstop: a runner older than 2700+900+300 s without progress is stopped (4357-4416) | A dead watchdog leaves a model for ever | H (103274c2) | poll tmr | 1 per poll | N: the daemon watches the supervisor |
| G8 | One lock per attempt with guard, owner identity and stale takeover (4053-4173) | Two starts, or cleanup during preparation | T C | prep rst front det can cln tmr | 4-6 | drop: one process and transactions. "One daemon per node" must then be enforced by a lock |
| G9 | One attempt of a task at a time (3794-3803, 7301-7304) | Two attempts work on one task | I | cln | 1 | covered: invariant 1 at the center; N-accept should refuse a second one too |
| G10 | Detach proven through a pipe: other session, own log, synced readiness (1262-1416) | The start dies with ssh and leaves nothing; retries every 40 s until the owner cancels | H (b2d03144) T | front | 1 | drop; the supervisor must outlive the daemon, and the same fault tests apply to it |
| G11 | Extra descriptors closed before the worker starts (1411-1413) | The ssh channel stays open | C | front | 1 | drop for ssh; SUP closes all but the lock and stdio |
| G12 | HUP and PIPE ignored (6107-6108, 6472-6473) | Loss of the link ends the work | T | front det | 2 | drop for ssh; SUP must survive a restart of the daemon |

### 1.8 Start deadline, outcome, terminal claim, cancel

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| H1 | The start is written with a deadline before the detach; the first writer fixes it (1819-1858, 6399-6412) | A chain killed at every link looks like work, or a retry moves the deadline for ever | H (b2d03144) T | front det | 2 | covered: invariant 3 and the start deadline |
| H2 | Every start ends in one of acceptance, result, classified failure; `status` names its states (1526-1590, 1739-1748, 4612-4640) | "Absent" is read as "in progress" or "failed" | H T | front det poll | 1 | covered: states, "absence proves nothing" |
| H3 | A real cause outranks "busy", a final one outranks a retryable one (1565-1570) | The owner sees "busy" instead of the reason | T | front det | 0-1 | N: store the first real cause; `busy` disappears |
| H4 | A retry removes only the failure it has read (1694-1737) | A retry erases a newer, final failure | T | front | 0-1 | drop: transaction |
| H5 | Only an observer that holds the attempt lock and sees all processes gone may declare failure (1592-1605, 1653-1692, 4642-4658) | A poll declares a living start dead | C T | poll tmr | 0-1 | covered: invariant 4 |
| H6 | One terminal claim with the identity of its owner; takeover only when the owner is proven dead (4194-4279) | Result, cancel and crash handler each publish an end | T C | det can tmr | 1 | N: one transaction. Before launch: invariant 3 |
| H7 | Cancel claims first, then stops; the worker looks at the claim before launch and after publishing the child (6668-6675, 6734-6753, 6799-6811, 7025-7053) | A model starts that nobody waits for | C T | can det | 1 | before launch covered by invariant 3; **after launch not described** (gap 10) |
| H8 | Cancel of a finished attempt returns its result (7021-7024) | A late cancel discards finished work | T | can | 0-1 | N: a cancel applied after sealing changes nothing (gap 10) |
| H9 | A cancelled or crashed attempt still keeps output, patch and state (4430-4608) | The work and the reason are lost with the crash | C T | can tmr | 0-1 | N-seal (gap 1); invariant 5 says "sealed" but not of what |
| H10 | Acceptance durable before the launch; the waiting mark appears before the acceptance (6659-6662) | A lost reply starts a second model | T C | det | 1 | covered: invariants 2 and 3 |
| H11 | A repeated `start` returns the result or receipt, or waits for the running one (6116-6126, 6284-6320) | Repeated request, repeated model | T | front | 0-n | covered: invariant 2 |

### 1.9 Result, write scope, finalizer

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| I1 | State of the tree recorded before the model sees it, with fingerprints (`capture_attempt_baseline` 2055-2193) | Names that macOS always shows as changed are blamed on, or committed by, the model | C H (a6b8fd68) | prep | 1 | N-launch; order against the handoff see 3.6 |
| I2 | `.ai-link/result.json` read as a private regular file of bounded size, then the old content restored (2195-2353) | The protocol file enters the commit; a link leaks a file; a tracked file of that name is lost | C T | det can tmr | 1 | N-seal |
| I3 | Result judged from Git: one commit, parent = base, no merge, right branch, nothing uncommitted, baseline intact, no bytecode, all paths in scope (2561-2723) | The model's own words decide; foreign commits or files outside the scope are delivered | C T | det can tmr | 1-3 | **N-seal, the only place it can happen**: for remote Codex the center does not run Git again (`engine.py` 8070-8076). (gap 1) |
| I4 | At most 4096 changed paths, 64 batches; more means "patch incomplete" and is refused (2590-2620, 2687-2689) | The argument list overflows; an incomplete list looks complete | C H (0411f229) | det | 1-3 | N-seal, C-result |
| I5 | Only untracked bytecode is removed, by exact name (2530-2559) | Generated files fail the task, or cleaning deletes work | C T | det | 1-2 | N-seal |
| I6 | Claude: any path outside the scope is a final state and the patch is not handed out (2689, 2769-2782, 6957, 6985, 7006) | A write outside the grant is delivered, or repaired by a second model | H (71e93d61) | det res | 1 | N-seal. **Codex differs**: a violation goes to the finalizer (packet text 3322-3326) and ends as `failed` with the patch transferred. Decide on one (3.5) |
| I7 | Patch written before anything repairs the tree; file sections compared before and after the finalizer (2621-2709) | The finalizer rewrites the work instead of committing it | T C | det | 1-3 | SUP and N-seal (gap 1) |
| I8 | Finalizer: at most 2 runs per attempt, counted after a place is held, fixed 900 s (3354-3461, 6515-6588, 6856-6888) | Endless model runs; or useful work without a commit is lost | T | det | 0-2 | SUP (gap 1). It is a **second model start in one attempt** |
| I9 | Crash after the commit: Git is judged first, no second model (6526-6543, 4491-4495) | Finished work is amended or repeated | C T | det tmr | 0-1 | N-seal; invariant 5 needs this exception (gap 1) |
| I10 | A question is a result state of its own and skips the finalizer (6848-6852) | A draft is committed as finished work | C | det | 0-1 | SUP and N-seal (outbox item) |
| I11 | A Claude result counts only with the driver's `.verified` file; exit 78 = model refused, no retry (332-335, 3345-3352, 6566) | An unproven reply or another model is accepted | C | det tmr | 1 | SUP |
| I12 | Verified commit copied as objects into the registered store, ref created only if absent, compared after (`promote_verified_branch` 938-972) | The commit is lost with the private tree; an existing branch is overwritten | C T | det can | 1 | N-seal, before the final record (gap 5) |
| I13 | Never merge, push, rebase, force or delete a branch with commits (44-46) | The owner's history changes | C T | all | - | N (gap 5) |
| I14 | Output cut to 4 MiB per stream after the end; it stays on the node (3454-3457, 4447-4461, 6829-6831) | Logs fill the disk; raw output reaches the center | T (limit); harm I | det | 1 | SUP: limit **while** writing. Today `stdout.raw` grows without limit during the run and the cut is not marked |
| I15 | Result frozen as a copy in its own directory: fixed file set, sizes, hashes, validated before the rename, 0500/0400, one generation (2817-3237) | Working files change during the transfer; two different "final" results | C T | res | 1 + replays | N-seal: one object with its manifest. Census of generations and mode repair: drop |
| I16 | 64 MiB for text files, **no limit for the patch** (2943-2950; tests "above eight MiB", "above sixty four MiB") | A limit would make finished work undeliverable | T | res | 1 | contradicts "one whole object of limited size" (gap 5) |
| I17 | Chunk only from the frozen copy, size compared, bounds (3239-3309, 6990-7008) | Pieces of different versions are joined | T | res | per chunk | drop with the ranges; C-result checks the hash of the whole |
| I18 | Freeze lock with a 2 s limit and exit 75 (3082-3120) | Two polls freeze twice | T C | res | 0-1 | drop |
| I19 | Final text of a failed admission or crash names the reason (4462-4467, 1662-1691) | A failure without explanation | I | det tmr | 0-1 | N-seal |

### 1.10 Handoff and restore

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| J1 | Bundle: signed digest, 24 MiB, one extra byte read, three digests bound once to the attempt (5904-5912, 5940-5946) | Another handoff is applied to the same attempt | T | rst | 0-1 | N-accept: part of the packet, invariant 2 |
| J2 | Only in this attempt's tree, only before acceptance, checked again under the lock (5914-5921, 5951-5967) | A handoff overwrites the work of a running model | C T | rst | 0-1 | N-launch: a step of preparation (gap 3) |
| J3 | A mark before applying; after a crash reset to the base, then replay (5968-5982) | Half a handoff is taken for the whole one | C T | rst | 0-1 | N-launch (gap 3) |
| J4 | No start while the mark exists or a bound handoff has no receipt (6137, 6413-6415, 6446) | The model works without the draft it should continue | T | front det | 2-3 | N-launch (gap 3) |

### 1.11 Cleanup, discard, salvage

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| K1 | Deletion needs a signed claim that the task has ended (7055-7064, 7107-7109) | A request deletes a running task | C | cln | 1 | covered for delivered results: invariant 7; discard needs its own (gap 5) |
| K2 | Unfinished work is not deleted without the owner's authority; its list and size are stored first (631-648, 7110-7149, 7377-7391) | Work that never reached the center disappears silently | T H (1b7fa15b) | cln | 1-2 | N-release (gap 5) |
| K3 | Delivery of every generation confirmed before expiry or discard (7193-7205, `check_transfers`) | The only copy of a result is deleted | T | cln | 1 | covered: invariant 7 |
| K4 | No process of the task lives and none has its directory as cwd (7308-7341) | Files vanish beneath a living process | C T | cln | per attempt | N-release: end of the tree; keep the cwd look on macOS (gap 11) |
| K5 | Private HEAD = verified commit, clean, no hidden changes, submodules, grafts, shallow or redirected metadata (7483-7516, 7552-7554) | Commits or edits outside the result are lost | C T | cln | 1 | N-seal must make this true; N-release compares with the manifest, not the whole search (gap 5) |
| K6 | Every private commit is reachable in the registered store; for an unchanged attempt also reflog and pseudo-refs (7517-7551) | A commit left by a reset is lost | H (c92a4429) C | cln | 1 | N-seal: put stray commits into the result or name them (gap 5) |
| K7 | No other attempt uses this tree's `node_modules` or object store (7558-7587) | Deleting one attempt breaks another | C | cln | 1 | N-release (gap 5) |
| K8 | Deletion: inside the root, two levels deep, no symlink, rename to `.deleting`, device and inode stored, one file system, resume after a crash (7401-7405, 7450-7478, 7588-7600, 7655-7700) | A mount, a swapped directory or a half-deleted tree leads to foreign files | T C | cln | 1-2 | N-release (gap 5) |
| K9 | The linked review tree belongs to exactly this repository; only its own registration is removed, locked ones stay (7620-7721) | Another worktree of the owner is unregistered | T | cln | 1 | N-release |
| K10 | Quarantine ref removed only when it holds the expected commit, and late if a review or a bundle still needs the base (3732-3751, 7610-7619, 7722-7725) | A moved ref is deleted; Git collects a base in use | C T | cln | 1 | N-release |
| K11 | Newest attempt first, all attempts locked, "cleaned" only when no tree is left (7170-7180, 7209-7211, 7782-7790) | The report says clean while trees remain | C T | cln | 1 | N-release: one row per attempt, no loop |
| K12 | Salvage: archive verified against its receipt before deletion, own store with quota and reserve, signed claim (7343-7376, `pro_salvage.py`) | "Rescued" work cannot be opened | T | cln | 0-1 | N-release (gap 5). Could be dropped if the sealed result contains all unfinished work |
| K13 | Dependencies harvested only from trees that are neither archived nor discarded; errors ignored (7392-7394) | A cache error stops cleanup | I | cln | 1 | N-release, optional |
| K14 | A small identity record remains after cleanup until expiry (7607-7609, 7747-7773, 7796-7821) | A repeated cleanup falls back to old rules | C | cln | 1 | N: keep the row after release, as long as invariant 1 needs it |
| K15 | Recovery survives one damaged attempt and reports it; polls recover when the heartbeat is older than 300 s (4714-4770) | One bad directory stops recovery for all | C H (0568470b) | tmr poll | 1 per poll | N: a fault in one attempt must not stop the loop (gap 13). Heartbeat: drop |

### 1.12 Credential screening

| # | Check | What goes wrong without it | Reason | When | Times | Place |
|---|---|---|---|---|---|---|
| L1 | `contains_secret` always answers "clean" (974-985, 6230-6257, 6430-6436) | Nothing: it checks nothing. The owner removed it. The branches after it cannot run | H C T | front det | 2 | drop, with `refuse_unscreenable_packet`; tests in `OneCredentialScannerTests` still demand the dead text |

## 2. Checks that protect only against the present driver

They can go with the old driver. Do not carry them into the node.

1. Detach over ssh: double fork, readiness pipe, `start.ready`, its guard and the 20 s wait (1262-1416, G10), HUP and
   PIPE (G12), refusal under ssh (B18), closing descriptors for the channel (G11).
2. Two processes for one start: `wait_for_admission`, `admission_change`, sibling contender, the "busy" class, 5 s and
   20 s waits (1427-1520, 6274-6326, 6355-6389), clearing a retryable failure (H4).
3. File locks between verbs: attempt lock with guard and stale takeover (G8), restore lock (4175-4192), 75 s wait in
   prepare (5167-5187), freeze lock (I18), sweep lock on Linux (D7).
4. Files in the role of a database: write-once links for identity, mode, profile, model (D5, B7), rank of outcomes
   between processes (H3), the terminal claim as a file (H6; its *rule* stays), repair of a marker left by one missing
   `unlink` (`reconcile_finalizer_marker` 4660-4686).
5. Recovery by polls: `recover_on_poll`, heartbeat file, `recover_admission_waiter`, `publish_observed_start_failure`
   (K15, H5).
6. Transfer by ranges: `chunk`, census of generations, repair of 0700 directories, lock-free replay (I17, parts of I15),
   and the old `get`.
7. Repeated proof: signature, installation, catalog, resources and packet once per command; the preflight receipt and
   its `endpoint_sha256`, needed because the state can change between commands.
8. Grammar of the forced command and length of the capability (A1, 4870-4879).
9. Compatibility: attempts without baseline (2419-2426, 5217-5228), patch hash without sections (2656-2660), rename
   sections (2690-2703), attempts without marker (941-944), starts without a base (6096-6101), receipts without model.
   They must live until the last old attempt is closed, in the old driver only.
10. Import-only attempts: a directory that exists because the import came before the launch identity (3690-3730,
    3756-3765, 7237-7257). If one packet names the base there is no such state.

These stay although they look like the old driver: G1 to G5 (identity before a signal), D4 for artifacts, C13, D6.

## 3. Reason not found: the question to ask

Searched: comments, both test files (names and the classes about endpoints), `git log -S` on the endpoint. Large commits
(c97dbb0b, 9c0694e5, bd3345c1, 0411f229, 337f068b) introduced most of these without naming the reason.

1. **C18, digest of the registered checkout around a review** (bd3345c1). Reason unknown. Should a commit of the owner
   during a review fail the review? The review tree is a separate copy at a fixed commit. If the check looks for a leak
   of the sandbox: is a test per profile enough?
2. **2700 s without progress, 900 s for the finalizer, 300 s margin** (c97dbb0b, 9c0694e5, 103274c2). Unknown how chosen.
   What is the longest silence of a legitimate run seen so far? One long test without output is the case to look at.
3. **180 s start deadline.** The need is documented (b2d03144), the number is not. The spec says 10 minutes: from which
   moment, and does waiting for a place count?
4. **At most 5 attempts.** Unknown. A budget, or only the length of a loop? The spec allows three attempts that never
   started, plus repeats by the owner. What happens at the sixth?
5. **Write outside the scope: Claude stops for good, Codex lets the finalizer look and fails later** (I6). Reason for the
   difference unknown; the Claude rule came later (71e93d61). Which one is wanted for all?
6. **Baseline before handoff** (I1, J2). Prepare records the baseline, restore changes the tree afterwards, so restored
   work counts as work of this attempt. Probably wanted, but written nowhere. Confirm, then make it a test.
7. **Numbers without a source**: nice 5, 4 MiB of output, 512 KiB packet, 24 MiB bundle, 805 306 368 bytes of pack,
   10 GB and 4 GB of disk, 1536 MB and 64 tasks per scope. Which come from a measurement, which can be configuration?
8. **The cut of the output to 4 MiB is silent.** Is a mark wanted? Nothing in the result shows it today.
9. **`SSLKEYLOGFILE` is removed only for Dot** (4916; 694f7f52 gives no reason). The allow list keeps it from the model.
   Remove it for the whole node?
10. **Result generations up to 99** (6969). Unknown whether more than one per attempt still occurs. The spec has one
    manifest per attempt; an answered question must then not produce a second one.
11. **Linux capacity fixed at 1** (185, c546463c). The size of the first host, or a rule for all?
12. **A fault of the Astra log helper ends the attempt for good** (6654-6657). Intended? Proposed: drop.
13. **`export-base`** has its deadline "to match the adapter". I did not establish who still calls it on this endpoint.

## 4. Protections the invariants do not cover, with proposed wording

Ordered by the damage if forgotten.

**1. What a seal means** (I3-I9, H9, E8). The invariants protect the transport of a result, not its truth. For remote
Codex the center does not run Git on the commit; it compares the node's own statements (`verify_write_result` in
`codex_pro.py`, `engine.py` 8070-8076).
> *A write attempt is sealed as `done` only after the tree is gone and the node has read from Git: exactly one commit
> whose only parent is the packet's base, on the attempt's branch, nothing uncommitted, all paths in the signed scope,
> at most 4096 paths, all listed. The full patch is stored before anything may change the tree. Otherwise the outcome
> says what failed and still contains patch, final text and logs.*
>
> *A finalizer is a second model start inside the attempt. Each of at most two has its own launch marker, no delegation
> and no task text; it may only commit what the stored patch contains. If the commit already exists, no model runs.*

Without the second part, invariants 3 (one marker) and 5 (never repeated by itself) either forbid today's finalizer or
leave it outside both.

**2. Hostile content of the tree** (C13, D6). The spec names sandbox and database, but not the node reading the tree. A
resident process makes it worse: one executed hook has the whole node.
> *Everything the model could write is data. The node runs Git on it only through the isolated reader (own environment,
> listed config keys, exact object store), follows no link, opens no special file, and reads with a size and a time
> limit. Scratch, marker and lock lie outside every directory a sandbox profile may write, temporary ones included.*

**3. Arrival of base and handoff** (C1-C8, J1-J4). The spec never says how the commit reaches the node; the target "at
most 5 remote commands" depends on it.
> *The packet names repository, commit, scope and the digests of source pack and handoff. The node accepts a pack only
> in quarantine, with signed size and digest, within the limits, and only if its objects are exactly the missing ones;
> no HEAD, index or branch of the owner moves. A handoff is applied before the launch marker; an interrupted one is
> reset to the base and applied again, never continued. The base is pinned until release.*

**4. What the model inherits** (E1-E4, E10).
> *The environment of the model is built from a list. It holds no key, token or address of the node except the socket of
> its own attempt, which is bound to this process tree. A test prints environment and open descriptors per profile.*

**5. Deletion, promotion and size** (I12, I13, I16, K2, K5-K8, K12, B16). Invariant 7 permits deletion after an
acknowledgement, but the result need not contain everything: private commits, ignored files, trees others depend on.
> *Before sealing, the verified commit is copied into the registered repository under the attempt's branch, which is
> created and never moved, merged or pushed. Family rights of the attempt are revoked before the seal is visible.
> Deletion after a full acknowledgement removes only the directory recorded by device and inode, on one file system, by
> rename first, and only if no other attempt uses it. Commits or files the manifest does not name stop the deletion.
> Unacknowledged work is deleted only by an owner command or the seven-day rule, after its list and size are stored.*
>
> *A result above the transfer limit is sealed and kept, reported with its size, and fetched by a separate owner
> command; it is never cut.*

**6. Commands and the authority behind them** (B1, B3, K1). "Generation" does not say which key. Pinned ssh protects the
channel; it does not fence an old center that still has its keys.
> *The node pins authority, signing key and lowest epoch. Offers and all commands that cancel, discard or release are
> signed and name task, attempt, packet hash and node instance; a retired key is refused whatever epoch it claims. The
> node refuses a packet for another node or instance.*

**7. Unknown restrictions** (B4).
> *A node refuses a packet with a field it does not know or cannot enforce. The refusal is an answer, not an attempt.*

**8. Capacity is shared with others** (F4, F5, F7, B17).
> *Places come from the pool of the host, which also serves heavy jobs and reviews. A place is held until the tree is
> gone, returned while a question waits, and claimed again before the next turn. Its class is a signed field.*

**9. Time limits of running and waiting** (F6, G6, G7).
> *A model without progress for the limit of its profile is stopped and sealed as `timed out`; waiting for a place or an
> answer does not count. The start deadline ends the right to start without a link; while the node is connected, the
> center prolongs it.*

**Conflict inside the spec:** today a start may wait 24 h for a place; the spec's right to start ends after 10 minutes.
With 12 places and more accepted attempts than places, or a host pause above 10 minutes, the marker says "never
started", three of these send the task to the owner (invariant 6), and a pause has become a failure (against invariant
10). Either the node accepts only what it can start soon, or `sync` renews the deadline.

**10. Stopping a running attempt** (G1-G5, H7, H8). Only the race before the launch is specified.
> *The supervisor stops its tree with TERM, a pause and KILL. It signals only a process whose PID, boot and start time it
> has recorded; an unreadable identity permits neither signal nor deletion. A cancel after the launch seals what exists;
> a cancel after the seal changes nothing.*

**11. The inherited lock does not show every process** (G5, K4, invariant 4). Verified on Linux: a child started by Python's
`subprocess` with its defaults (`close_fds=True`) is alive while the lock is free. Tools of a model may well start
processes this way, so a background process can survive a "gone" tree. Not verified: whether Codex passes the descriptor
to its tools at all. The process group in turn misses children that called `setsid`.
> *A free lock is necessary but not sufficient. On Linux the attempt is over when its control group is empty; on macOS
> when a census by session, parent and recorded birth finds nothing and no process has its working directory in the tree.
> If this cannot be determined, place and tree are kept and the owner is told.*

**12. Work of the wrapper that is not an attempt**: `health` with Claude enrollment (4921-4965), `dot-send` and `dot-poll`
(4902-4919), `export-base`, the daily sweep, archive expiry, the dependency cache. Step 7 deletes the old driver.
> *The list of functions of the endpoint that are not attempts, each with its new place, is a gate of step 7.*

**13. One bad attempt, one shared login** (K15, A8).
> *An error while one attempt is handled ends the handling of this attempt only; it is reported and the loop continues.
> Attempts that share a login directory do not change its rights while another runs.*

Smaller additions: output is limited while it is written, with a mark if cut (I14; today `stdout.raw` can fill the disk
during a run); readiness answers are `yes`, `no` or `unknown`, and `unknown` is a pause (B9); exactly one daemon per
node instance, held by a lock (replaces G8).

## 5. What was verified and what was not

- Verified by reading: behaviour, lines and call places of the rows; that `contains_secret` is empty; that the center
  accepts the node's Git statements for remote Codex.
- Verified by running: only the lock experiment of gap 11 (a few lines of Python). No repository test was run.
- Inferred: every reason marked `I`, the numbers in "Times", all proposed places, and that macOS behaves like Linux in
  gap 11 (Python itself closes the descriptors).
- Not looked into: the internals listed at the top.
