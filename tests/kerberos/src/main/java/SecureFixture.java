import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.hadoop.fs.permission.FsPermission;
import org.apache.hadoop.hdfs.HdfsConfiguration;
import org.apache.hadoop.hdfs.MiniDFSCluster;
import org.apache.hadoop.minikdc.MiniKdc;
import org.apache.hadoop.security.UserGroupInformation;

/** One disposable KDC, NameNode and DataNode. The parent owns the working directory. */
public class SecureFixture {
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]).toAbsolutePath();
        if (args.length == 2 && args[1].equals("simple")) {
            HdfsConfiguration simple = new HdfsConfiguration();
            simple.set("hdfs.minidfs.basedir", dir.resolve("simple-dfs").toString());
            var cluster = new MiniDFSCluster.Builder(simple).numDataNodes(1).build();
            try {
                cluster.waitActive();
                var fs = cluster.getFileSystem();
                try (var file = fs.create(new org.apache.hadoop.fs.Path("/export/private.txt"))) {
                    file.writeBytes("simple fixture");
                }
                Files.writeString(dir.resolve("simple-ready"), "hdfs://127.0.0.1:" + cluster.getNameNodePort());
                System.in.read();
            } finally {
                cluster.shutdown();
            }
            return;
        }
        MiniKdc kdc = new MiniKdc(MiniKdc.createConf(), dir.resolve("kdc").toFile());
        kdc.setTransport("UDP");
        kdc.start();
        try {
            for (String user : new String[] {"alice", "bob", "gateway", "HTTP/localhost", "hdfs/localhost"}) {
                kdc.createPrincipal(dir.resolve(user.replace('/', '-') + ".keytab").toFile(), user);
            }
            String hdfs = "hdfs/localhost@" + kdc.getRealm();
            String keytab = dir.resolve("hdfs-localhost.keytab").toString();
            HdfsConfiguration conf = new HdfsConfiguration();
            conf.set("hadoop.security.authentication", "kerberos");
            conf.set("hadoop.proxyuser.gateway.hosts", "127.0.0.1,localhost,::1");
            conf.set("hadoop.proxyuser.gateway.users", "alice,bob");
            conf.set("dfs.namenode.kerberos.principal", hdfs);
            conf.set("dfs.datanode.kerberos.principal", hdfs);
            conf.set("dfs.namenode.keytab.file", keytab);
            conf.set("dfs.datanode.keytab.file", keytab);
            conf.setBoolean("dfs.block.access.token.enable", true);
            conf.setBoolean("ignore.secure.ports.for.testing", true);
            conf.set("dfs.data.transfer.protection", "privacy");
            conf.set("hadoop.rpc.protection", "privacy");
            conf.set("hdfs.minidfs.basedir", dir.resolve("dfs").toString());
            UserGroupInformation.setConfiguration(conf);
            UserGroupInformation.loginUserFromKeytab(hdfs, keytab);
            MiniDFSCluster cluster = new MiniDFSCluster.Builder(conf).numDataNodes(1).build();
            try {
                cluster.waitActive();
                var fs = cluster.getFileSystem();
                var file = new org.apache.hadoop.fs.Path("/export/private.txt");
                try (var stream = fs.create(file)) {
                    stream.writeBytes("alice-private\n");
                }
                fs.setOwner(file, "alice", null);
                fs.setPermission(file, new FsPermission("600"));
                Files.copy(kdc.getKrb5conf().toPath(), dir.resolve("krb5.conf"));
                Files.writeString(dir.resolve("ready"), "hdfs://127.0.0.1:" + cluster.getNameNodePort());
                System.in.read();
            } finally {
                cluster.shutdown();
            }
        } finally {
            kdc.stop();
        }
    }
}
