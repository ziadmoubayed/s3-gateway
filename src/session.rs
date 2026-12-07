use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use s3s::{
    S3ErrorCode, S3Result,
    auth::{S3Auth, SecretKey},
};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub struct Session {
    pub user: String,
    pub bucket: String,
    pub token: SecretKey,
    signing_secret: SecretKey,
    pub expires: i64,
}

#[derive(Clone, Default)]
pub struct Sessions(Arc<Mutex<HashMap<String, Arc<Session>>>>);

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Credentials {
    version: u8,
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expiration: String,
}

fn random_string<const N: usize>() -> Result<String, crate::Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| "OS random generator unavailable")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

impl Sessions {
    pub fn issue(
        &self,
        user: &str,
        bucket: &str,
        lifetime: u64,
    ) -> Result<Credentials, crate::Error> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let ttl = lifetime.min(900);
        if ttl == 0 {
            return Err("expired Kerberos context".into());
        }
        let end = OffsetDateTime::from_unix_timestamp(now + ttl as i64)?;
        let creds = Credentials {
            version: 1,
            access_key_id: random_string::<18>()?,
            secret_access_key: random_string::<32>()?,
            session_token: random_string::<32>()?,
            expiration: end.format(&Rfc3339)?,
        };
        let mut sessions = self.0.lock().map_err(|_| "session store unavailable")?;
        sessions.retain(|_, s| s.expires > now);
        if sessions.len() >= 8192 || sessions.contains_key(&creds.access_key_id) {
            return Err("session store capacity".into());
        }
        sessions.insert(
            creds.access_key_id.clone(),
            Arc::new(Session {
                user: user.into(),
                bucket: bucket.into(),
                token: creds.session_token.clone().into(),
                signing_secret: creds.secret_access_key.clone().into(),
                expires: end.unix_timestamp(),
            }),
        );
        Ok(creds)
    }

    pub fn lookup(&self, key: &str) -> S3Result<Arc<Session>> {
        self.0
            .lock()
            .map_err(|_| S3ErrorCode::InternalError)?
            .get(key)
            .cloned()
            .ok_or_else(|| S3ErrorCode::InvalidAccessKeyId.into())
    }
}

#[async_trait::async_trait]
impl S3Auth for Sessions {
    async fn get_secret_key(&self, access_key: &str) -> S3Result<SecretKey> {
        let session = self.lookup(access_key)?;
        if OffsetDateTime::now_utc().unix_timestamp() >= session.expires {
            return Err(S3ErrorCode::ExpiredToken.into());
        }
        Ok(session.signing_secret.clone())
    }
}
