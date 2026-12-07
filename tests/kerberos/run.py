"""Run the real HTTPS credential exchange and two-user HDFS read on loopback."""
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).resolve().parent


def run(argv, *, env=None, cwd=None, check=True):
    return subprocess.run(argv, env=env, cwd=cwd, capture_output=True, text=True,
                          check=check, timeout=180)


@contextlib.contextmanager
def service(argv, env, work, name):
    log = work / (name + ".log")
    with log.open("w") as stream:
        process = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.PIPE,
                                   stdout=stream, stderr=subprocess.STDOUT)
        try:
            yield process, log
        except Exception:
            # Logs contain fixture diagnostics, never the temporary S3 credentials.
            print(log.read_text()[-5000:], file=sys.stderr)
            raise
        finally:
            process.stdin.close()
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def wait_for(process, probe):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if result := probe():
            return result
        if process.poll() is not None:
            raise RuntimeError(f"fixture process exited with status {process.returncode}")
        time.sleep(0.1)
    raise RuntimeError("fixture startup timed out")


def exercise(work):
    env = os.environ.copy()
    # Ignore ambient AWS credentials and profiles so the helper is really exercised.
    env = {k: v for k, v in env.items() if not k.startswith("AWS_")}
    env.update(AWS_CONFIG_FILE=str(work / "aws-config"), AWS_PROFILE="gateway",
               AWS_SHARED_CREDENTIALS_FILE=str(work / "no-shared-creds"),
               AWS_EC2_METADATA_DISABLED="true", AWS_MAX_ATTEMPTS="1",
               CURL_CA_BUNDLE=str(work / "tls.crt"), AWS_CA_BUNDLE=str(work / "tls.crt"),
               KRB5_CONFIG=str(work / "krb5.conf"), KRB5_KTNAME=str(work / "HTTP-localhost.keytab"),
               KRB5RCACHEDIR=str(work))
    run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", "tls.key", "-out", "tls.crt"], cwd=work)
    cp = os.getenv("GATEWAY_TEST_CLASSPATH")
    if not cp:
        cp_file = work / "classpath"
        run(["mvn", "-q", "-f", str(FIXTURE / "pom.xml"), "dependency:build-classpath",
             "-Dmdep.outputFile=" + str(cp_file)])
        cp = cp_file.read_text().strip()
    run(["javac", "-cp", cp, "-d", str(work), str(FIXTURE / "src/main/java/SecureFixture.java")])
    log4j = work / "log4j.properties"
    log4j.write_text("log4j.rootLogger=WARN,console\nlog4j.appender.console=org.apache.log4j.ConsoleAppender\n"
                     "log4j.appender.console.layout=org.apache.log4j.PatternLayout\n"
                     "log4j.appender.console.layout.ConversionPattern=%c %m%n\n"
                     "log4j.logger.org.apache.hadoop.hdfs.server.namenode.FSNamesystem.audit=INFO\n")
    java = ["java", "-Xmx768m", "-XX:ActiveProcessorCount=4", "--add-opens=java.base/java.lang=ALL-UNNAMED",
            "-Dlog4j.configuration=" + log4j.as_uri(), "-cp", cp + os.pathsep + str(work),
            "SecureFixture", str(work)]
    with service(java, env, work, "hadoop") as (cluster, audit):
        ready = work / "ready"
        wait_for(cluster, lambda: ready.exists() and ready.stat().st_size)
        # A single local NameNode has no failover peer. Surface its first error.
        (work / "hdfs-site.xml").write_text("<configuration><property>"
            "<name>dfs.client.failover.max.attempts</name><value>0</value>"
            "</property><property><name>dfs.data.transfer.protection</name>"
            "<value>privacy</value></property></configuration>")
        clients = {}
        for user in ("alice", "bob"):
            clients[user] = dict(env, KRB5CCNAME="FILE:" + str(work / (user + ".ccache")))
            run(["kinit", "-kt", str(work / (user + ".keytab")), user + "@EXAMPLE.COM"], env=clients[user])
        config = dict(listen="127.0.0.1:0", tls_cert="tls.crt", tls_key="tls.key",
                      http_principal="HTTP/localhost@EXAMPLE.COM", hdfs_principal="gateway@EXAMPLE.COM",
                      hdfs_keytab=str(work / "gateway.keytab"), hdfs_url=ready.read_text(),
                      hadoop_conf_dir=str(work), bucket="reports", root="/export",
                      users={u + "@EXAMPLE.COM": u for u in clients})
        (work / "gateway.json").write_text(json.dumps(config))
        binary = ROOT / "target/debug/s3-hdfs-gateway"
        with service([binary, "gateway.json"], env, work, "gateway") as (gateway, log):
            def configure_client(process, server_log):
                match = wait_for(process, lambda: re.search(r"listening on https://127\.0\.0\.1:(\d+)", server_log.read_text()))
                endpoint = "https://localhost:" + match[1]
                (work / "aws-config").write_text("[profile gateway]\nregion = us-east-1\ns3 =\n"
                    "    addressing_style = path\n" + f'credential_process = "{helper}" {endpoint}\n')
                return endpoint

            helper = ROOT / "scripts/gateway-credentials"
            url = configure_client(gateway, log)

            def read(user, *args, extra_env=None):
                command = ["aws", "--endpoint-url", url, "s3api", "get-object", "--bucket", "reports",
                           "--key", "private.txt", *args, str(work / (user + ".out"))]
                return run(command, env=extra_env or clients[user], check=False)

            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                alice, bob = list(pool.map(read, ["alice", "bob"]))
            assert alice.returncode == 0, alice.stderr
            assert (work / "alice.out").read_bytes() == b"alice-private\n"
            assert bob.returncode and "AccessDenied" in bob.stderr, bob.stderr
            partial = read("alice", "--range", "bytes=1-3")
            assert partial.returncode == 0 and (work / "alice.out").read_bytes() == b"lic", partial.stderr

            # Mix two independently issued sessions. The genuine signing key alone is insufficient.
            issued = {u: json.loads(run([helper, url], env=clients[u]).stdout) for u in clients}
            bad = dict(clients["alice"], AWS_ACCESS_KEY_ID=issued["alice"]["AccessKeyId"],
                       AWS_SECRET_ACCESS_KEY=issued["alice"]["SecretAccessKey"],
                       AWS_SESSION_TOKEN=issued["bob"]["SessionToken"])
            mismatch = read("alice", extra_env=bad)
            assert mismatch.returncode and "InvalidToken" in mismatch.stderr, mismatch.stderr

            del bad["AWS_SESSION_TOKEN"]
            missing_token = read("alice", extra_env=bad)
            assert missing_token.returncode and "InvalidToken" in missing_token.stderr, missing_token.stderr
            bad["AWS_SECRET_ACCESS_KEY"] = issued["bob"]["SecretAccessKey"]
            bad["AWS_SESSION_TOKEN"] = issued["alice"]["SessionToken"]
            wrong_signature = read("alice", extra_env=bad)
            assert wrong_signature.returncode and "SignatureDoesNotMatch" in wrong_signature.stderr, wrong_signature.stderr
            unsupported = run(["aws", "--endpoint-url", url, "s3api", "list-objects-v2",
                               "--bucket", "reports"], env=clients["alice"], check=False)
            assert unsupported.returncode and "NotImplemented" in unsupported.stderr, unsupported.stderr

            lines = [line for line in audit.read_text().splitlines() if "cmd=open" in line and "src=/export/private.txt" in line]
            for user, allowed in [("alice", "true"), ("bob", "false")]:
                assert any(f"allowed={allowed}" in line and f"ugi={user} " in line and
                           "via gateway" in line for line in lines), lines
            for line in lines:
                print(line)
            unsigned = read("alice", "--no-sign-request")
            assert unsigned.returncode and "AccessDenied" in unsigned.stderr, unsigned.stderr

            # A normal SIMPLE-mode NameNode must never satisfy a gateway read.
            with service(java + ["simple"], env, work, "simple-hadoop") as (simple, _):
                ready = work / "simple-ready"
                wait_for(simple, lambda: ready.exists() and ready.stat().st_size)
                config["hdfs_url"] = ready.read_text()
                (work / "simple.json").write_text(json.dumps(config))
                with service([binary, "simple.json"], env, work, "simple-gateway") as (other, other_log):
                    url = configure_client(other, other_log)
                    rejected = read("alice")
                    assert rejected.returncode and "InternalError" in rejected.stderr, rejected.stderr
                    assert "No valid SASL mechanism" in other_log.read_text(), other_log.read_text()
            print("Passed concurrent reads, byte range, session binding, audit, anonymous and SIMPLE rejection checks.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="s3-hdfs-acceptance-") as directory:
        exercise(Path(directory).resolve())
