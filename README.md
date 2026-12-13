# cells-runtime

Planned Rust library for host-local execution. Start with a fake backend for
lifecycle tests. The first real provider will run Linux microVMs on KVM.
Evaluate Firecracker first. OCI containers are a later, separate provider.

See the [compute contract](https://github.com/bitop-cells/cells-docs/blob/main/COMPUTE.md).
A provider reports capabilities, quotes overhead, prepares the workload,
starts it, inspects it, stops it and verifies cleanup. Optional operations
such as snapshots are negotiated, not required by the base interface.

Backends must describe their isolation and capabilities explicitly. No silent
fallback from a microVM to a container. Track every disposable disk, process
and network resource by allocation ID and generation so cleanup can be retried.
