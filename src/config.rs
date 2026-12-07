use serde::Deserialize;
use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub http_principal: String,
    pub hdfs_principal: String,
    pub hdfs_keytab: String,
    pub hdfs_url: String,
    pub hadoop_conf_dir: String,
    pub bucket: String,
    pub root: String,
    pub users: HashMap<String, String>,
}

impl Config {
    pub fn load(path: &str) -> Result<Self, crate::Error> {
        let c: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if !c.hdfs_url.starts_with("hdfs://")
            || c.hdfs_url[7..].is_empty()
            || c.hdfs_url[7..].contains(['/', '?', '#', '@'])
        {
            return Err("hdfs_url must contain an hdfs:// authority only".into());
        }
        if c.root != "/"
            && !c
                .root
                .strip_prefix('/')
                .is_some_and(crate::policy::valid_key)
        {
            return Err("root must be a canonical absolute HDFS directory".into());
        }
        if c.bucket.is_empty()
            || c.bucket.contains('/')
            || c.users.is_empty()
            || c.users.iter().any(|(principal, user)| {
                !principal.contains('@')
                    || user.is_empty()
                    || !user
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
        {
            return Err("invalid bucket or principal-to-Hadoop-user mapping".into());
        }
        Ok(c)
    }
}
