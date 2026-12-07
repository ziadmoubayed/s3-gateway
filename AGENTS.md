# Gateway development

Implement the gateway in Rust with the native HDFS client. Use the verified S3 session to choose the effective Hadoop user for every backend operation.

For each supported S3 operation, add an entry to the registry in `src/policy.rs`, define a pure plan and its contract, then implement the executor. Keep HDFS I/O in the executor. Add a Kani proof for the operation's identity, scope, and operation-specific postconditions. Update the operation map in the README and test the S3 entry point.

Run the formatter, Clippy, Rust tests, Kani proofs and Kerberized acceptance suite as described in the README. Keep credentials, keytabs and generated fixtures outside the repository.
