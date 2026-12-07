This directory contains the Rust sources and build manifest of hadoop-native
0.1.0, from Kimahriman/hdfs-native commit
d0d46fec7490848ed8ae707e2a3c20c815d1e80d (Apache-2.0).

The gateway patch in src/security/sasl.rs requires an authenticated SASL
session when the client supplies explicit Kerberos credentials. It skips
SIMPLE during mechanism selection and rejects completion without a session.
Retain these guarantees when updating the dependency.
