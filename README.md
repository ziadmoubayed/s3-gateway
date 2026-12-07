# S3 gateway for Kerberized HDFS

This Rust service exposes one configured HDFS directory as a path-style S3 bucket. The first operation is `GetObject`, including single byte ranges. Data streams from HDFS using the native Rust client. The AWS CLI and SDKs use ordinary SigV4-signed requests.

## Identity and authorization

1. A user runs `kinit`. The AWS CLI invokes the credential helper, which authenticates to `POST /_auth/session` over HTTPS with Kerberos Negotiate. The helper keeps the user's ticket-granting ticket on the client.
2. The gateway accepts a completed Kerberos context for its HTTP principal and maps the full authenticated principal to a configured Hadoop username. It issues a random access key, signing secret, and session token for reads of the configured bucket. The session lifetime is at most 15 minutes and is capped by the remaining GSS context lifetime.
3. For each S3 request, `s3s` verifies the SigV4 signature. The gateway checks the session token, expiration, bucket, operation and object key. A successful plan carries the verified Hadoop user into the executor.
4. The executor opens the file through that user's HDFS client. The gateway authenticates to the NameNode with its service keytab. Hadoop's proxy-user rules and the effective user's HDFS permissions apply. Each mapped Hadoop identity has its own lazily initialized NameNode client.

Sessions live in memory in one gateway process. Restarting it invalidates issued credentials. A client holding an old session can invoke its credential helper again. This milestone targets a single replica.

## Run the service

Build with Rust 1.96 or later, a C compiler, libclang, pkg-config, and MIT Kerberos GSSAPI development headers and libraries. Install a curl build with SPNEGO on client hosts. On macOS with Homebrew MIT Kerberos, set the following before building and running:

```sh
export LIBGSSAPI_IMPL=mit
export LIBGSSAPI_PREFIX="$(brew --prefix krb5)"
export PKG_CONFIG_PATH="$LIBGSSAPI_PREFIX/lib/pkgconfig"
export DYLD_LIBRARY_PATH="$LIBGSSAPI_PREFIX/lib"
```

Provision a TLS certificate for the gateway hostname, the corresponding HTTP service keytab, and a dedicated HDFS proxy principal and keytab. Set `KRB5_KTNAME` to the HTTP acceptor keytab. Put the cluster's `core-site.xml` and `hdfs-site.xml` in the configured Hadoop directory, including its DataNode transfer-protection settings.

For a service principal whose Hadoop short name is `gateway`, a cluster administrator could grant proxy authority with the following `core-site.xml` entries. Use the actual gateway source host and eligible users or groups for your cluster.

```xml
<property><name>hadoop.proxyuser.gateway.hosts</name><value>gw01.example.org</value></property>
<property><name>hadoop.proxyuser.gateway.users</name><value>alice,bob</value></property>
```

Configure the gateway in a JSON file such as `gateway.json`:

```json
{
  "listen": "127.0.0.1:8443",
  "tls_cert": "/etc/gateway/tls-chain.pem",
  "tls_key": "/etc/gateway/tls-key.pem",
  "http_principal": "HTTP/gw01.example.org@EXAMPLE.ORG",
  "hdfs_principal": "gateway/gw01.example.org@EXAMPLE.ORG",
  "hdfs_keytab": "/etc/gateway/hdfs.keytab",
  "hdfs_url": "hdfs://analytics",
  "hadoop_conf_dir": "/etc/hadoop/conf",
  "bucket": "reports",
  "root": "/warehouse/published/reports",
  "users": {
    "alice@EXAMPLE.ORG": "alice",
    "bob@EXAMPLE.ORG": "bob"
  }
}
```

Choose the listener address reachable from the clients. The example binds to loopback. Paths in the configuration resolve relative to the service working directory.

```sh
export KRB5_KTNAME=/etc/gateway/http.keytab
cargo run --locked --release -- gateway.json
```

Install [gateway-credentials](scripts/gateway-credentials) on the client. Configure the AWS profile in `~/.aws/config`:

```ini
[profile hdfs]
region = us-east-1
credential_process = /usr/local/bin/gateway-credentials https://gw01.example.org:8443
s3 =
    addressing_style = path
```

Trust the gateway's TLS CA in both curl and the AWS client. Then use an existing key in the exported directory:

```sh
kinit alice@EXAMPLE.ORG
aws --profile hdfs --endpoint-url https://gw01.example.org:8443 \
    s3api get-object --bucket reports --key 2026/q1.csv ./q1.csv
```

## Operation map

| S3 operation | Plan and HDFS effect | Contract |
| --- | --- | --- |
| `GetObject` | Bind the authorized user, bucket-relative key and requested range. Open with the user's native HDFS client, resolve the span against the opened file length, and stream it. | Full reads return 200. Single ranges return 206. Unsatisfiable ranges return 416. HDFS permission failures return 403. |

The runtime registry and production planner are in [policy.rs](src/policy.rs). Keys must have nonempty path components. The gateway rejects dot segments, HDFS reserved components, backslashes, colons, and control characters. The pilot supports header-signed requests. Bucket listing, uploads, presigned URLs, conditional reads, version selection and multipart selection are outside its operation map. KMS-backed HDFS encryption zones require additional client support.

## Verify

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
mkdir -p target/kani
kani --target-dir target/kani src/policy.rs
```

Kani checks the production plan constructor over modeled session identities, bucket matches, key validity, token matches and arbitrary expiry times. It checks full, suffix and offset ranges over all 64-bit lengths and offsets. GSSAPI, SigV4 verification, key parsing, and Hadoop ACL decisions are outside those proofs.

The acceptance suite starts disposable Hadoop 3.5.0 and Kerberos services and creates temporary TLS keys, service keytabs, users and files. It requires a JDK 17, Maven, the AWS CLI, Python 3, OpenSSL, MIT `kinit`, and curl with SPNEGO. It uses local sockets. Maven downloads the test dependencies on the first run.

```sh
cargo build --locked
python3 tests/kerberos/run.py
```

The test checks Alice's bytes, Bob's denial, both identities in the NameNode audit log, range reads and credential rejection. It also exercises a separate SIMPLE-only NameNode. The gateway's small [native RPC patch](vendor/hadoop-native/PATCH.md) requires authenticated SASL when explicit Kerberos credentials are configured.
