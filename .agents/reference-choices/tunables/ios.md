## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `ios::core::DEFAULT_WORKERS` | 2 | O | The extension runs under a memory limit (`crates/engine/src/host.rs:65`) that every worker's stack and allocator arena is charged to, so the default is the fewest workers that keep one blocked worker from stopping the runtime. A host sets another with `worker_threads`. Not yet measured on a device. |
| `ios::abi::EXTENDED_MITM_BUDGET` | 128 MiB | O | The smallest watchdog limit the extended MITM tier (`engine::host::IOS_MITM_EXTENDED`) runs under (`crates/engine/src/host.rs:88`): its 16 MiB of body buffer and 96 MiB of script memory fit there beside the 44 MiB the rest of the core is budgeted for, while under it the strict tier applies. A jailbroken device raises the extension's limit to 200 MiB, which the host passes less 16 MiB; the stock 50 MiB stays strict. |
| `ios::notify::SCRIPT_QUIET` | 1 s | O | A script's notification within this long of its last one that reached the extension is dropped (`bins/ios/src/notify.rs:76`), the same second the app waits between two banners of one script while it is in front, so a script posting in a loop raises one system notification a second at most rather than a stack of them. |
