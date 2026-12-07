use crate::{
    config::Config,
    policy::{self, Grant, Range, ReadPlan, Rejection},
    session::Sessions,
};
use hdfs_native::{Client, ClientBuilder, HdfsError};
use s3s::{
    S3, S3Error, S3ErrorCode as Code, S3Request, S3Response, S3Result,
    access::{S3Access, S3AccessContext},
    dto::{GetObjectInput, GetObjectOutput, StreamingBlob},
};
use std::{collections::HashMap, sync::Arc};
use subtle::ConstantTimeEq;
use sync_wrapper::SyncStream;
use tokio::sync::OnceCell;

pub struct Gateway {
    config: Arc<Config>,
    sessions: Sessions,
    clients: HashMap<String, OnceCell<Client>>,
}

pub struct ReadAccess;

#[async_trait::async_trait]
impl S3Access for ReadAccess {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        cx.credentials().ok_or(Code::AccessDenied)?;
        policy::operation(cx.s3_op().name()).ok_or(Code::NotImplemented)?;
        Ok(())
    }
}

fn hdfs_error(error: HdfsError) -> S3Error {
    let code = match &error {
        HdfsError::FileNotFound(_) | HdfsError::IsADirectoryError(_) => Code::NoSuchKey,
        HdfsError::RPCError(class, _) | HdfsError::FatalRPCError(class, _)
            if class.ends_with(".AccessControlException")
                || class.ends_with(".AuthorizationException") =>
        {
            Code::AccessDenied
        }
        HdfsError::RPCError(class, _) if class.ends_with(".FileNotFoundException") => {
            Code::NoSuchKey
        }
        _ => {
            eprintln!("HDFS read failed: {error}");
            Code::InternalError
        }
    };
    code.into()
}

impl Gateway {
    pub fn new(config: Arc<Config>, sessions: Sessions) -> Self {
        let clients = config
            .users
            .values()
            .map(|u| (u.clone(), OnceCell::new()))
            .collect();
        Self {
            config,
            sessions,
            clients,
        }
    }

    async fn client_for(&self, user: &str) -> S3Result<&Client> {
        let slot = self.clients.get(user).ok_or(Code::AccessDenied)?;
        let cfg = &self.config;
        slot.get_or_try_init(|| async {
            ClientBuilder::new()
                .with_url(&cfg.hdfs_url)
                .with_config_dir(&cfg.hadoop_conf_dir)
                .with_config([("hadoop.security.authentication", "kerberos")])
                .with_kerberos_principal(&cfg.hdfs_principal)
                .with_kerberos_keytab(&cfg.hdfs_keytab)
                .with_user(user)
                .build_async()
                .await
        })
        .await
        .map_err(hdfs_error)
    }

    async fn execute(&self, plan: ReadPlan<'_>) -> S3Result<GetObjectOutput> {
        let client = self.client_for(plan.user()).await?;
        let reader = client
            .read(&plan.path(&self.config.root))
            .await
            .map_err(hdfs_error)?;
        let size = reader.file_length() as u64;
        let span = plan.range.resolve(size).ok_or(Code::InvalidRange)?;
        let length = span.end - span.start;
        let content_range = (plan.range != Range::Full)
            .then(|| format!("bytes {}-{}/{}", span.start, span.end - 1, size));
        let stream = reader.read_range_stream(span.start as usize, length as usize);
        Ok(GetObjectOutput {
            body: Some(StreamingBlob::wrap(SyncStream::new(stream))),
            content_length: Some(i64::try_from(length).map_err(|_| Code::InternalError)?),
            accept_ranges: Some("bytes".into()),
            content_range,
            content_type: Some("application/octet-stream".into()),
            ..Default::default()
        })
    }
}

#[async_trait::async_trait]
impl S3 for Gateway {
    async fn get_object(
        &self,
        req: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        // s3s verified the SigV4 signature before dispatching this typed request.
        let credentials = req.credentials.ok_or(Code::AccessDenied)?;
        let session = self.sessions.lookup(&credentials.access_key)?;
        let mut tokens = req.headers.get_all("x-amz-security-token").iter();
        let token = tokens.next().ok_or(Code::InvalidToken)?;
        if tokens.next().is_some() {
            return Err(Code::InvalidToken.into());
        }
        let matches = token
            .as_bytes()
            .ct_eq(session.token.expose().as_bytes())
            .into();
        let input = req.input;
        let range = match input.range {
            None => Range::Full,
            Some(s3s::dto::Range::Int { first, last }) => Range::From { first, last },
            Some(s3s::dto::Range::Suffix { length }) => Range::Suffix(length),
        };
        let grant = Grant {
            user: &session.user,
            bucket: &session.bucket,
            expires: session.expires,
        };
        let plan = policy::get_object(
            &grant,
            matches,
            time::OffsetDateTime::now_utc().unix_timestamp(),
            &input.bucket,
            policy::ObjectKey::parse(&input.key),
            range,
        )
        .map_err(|err| match err {
            Rejection::Denied => Code::InvalidToken,
            Rejection::Expired => Code::ExpiredToken,
            Rejection::UnknownBucket => Code::NoSuchBucket,
            Rejection::InvalidKey => Code::InvalidArgument,
        })?;
        // ChecksumMode requests optional stored checksums. HDFS supplies no S3 checksum metadata.
        if input.expected_bucket_owner.is_some()
            || input.if_match.is_some()
            || input.if_none_match.is_some()
            || input.if_modified_since.is_some()
            || input.if_unmodified_since.is_some()
            || input.part_number.is_some()
            || input.version_id.is_some()
            || input.request_payer.is_some()
            || input.response_cache_control.is_some()
            || input.response_content_disposition.is_some()
            || input.response_content_encoding.is_some()
            || input.response_content_language.is_some()
            || input.response_content_type.is_some()
            || input.response_expires.is_some()
            || input.sse_customer_algorithm.is_some()
            || input.sse_customer_key.is_some()
            || input.sse_customer_key_md5.is_some()
        {
            return Err(Code::NotImplemented.into());
        }
        self.execute(plan).await.map(S3Response::new)
    }
}
