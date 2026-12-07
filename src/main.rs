mod config;
mod negotiate;
mod object;
mod policy;
mod session;

use config::Config;
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use s3s::{
    Body,
    config::{S3Config, StaticConfigProvider},
    service::{S3Service, S3ServiceBuilder},
};
use std::{fs::File, io::BufReader, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

fn tls(config: &Config) -> Result<TlsAcceptor, Error> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(&config.tls_cert)?))
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(File::open(&config.tls_key)?))?
        .ok_or("missing TLS private key")?;
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

#[derive(Clone)]
struct Endpoint {
    s3: S3Service,
    sessions: session::Sessions,
    cred: libgssapi::credential::Cred,
    config: Arc<Config>,
}

impl Endpoint {
    async fn handle(
        self,
        request: Request<Incoming>,
        handshake: negotiate::Handshake,
    ) -> std::io::Result<Response<Body>> {
        if request.method() == Method::POST
            && request.uri().path() == "/_auth/session"
            && request.uri().query().is_none()
        {
            let (parts, _) = request.into_parts();
            let result = tokio::task::spawn_blocking(move || {
                negotiate::exchange(
                    parts.headers,
                    handshake,
                    self.cred,
                    &self.config,
                    &self.sessions,
                )
            })
            .await;
            return match result {
                Ok(Ok(response)) => Ok(response),
                _ => Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Body::empty())
                    .map_err(std::io::Error::other),
            };
        }
        self.s3
            .call(request.map(Body::from))
            .await
            .map_err(std::io::Error::other)
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: s3-hdfs-gateway CONFIG.json")?;
    let config = Arc::new(Config::load(&path)?);
    let acceptor = tls(&config)?;
    let http_cred = negotiate::acceptor(&config.http_principal)?;
    let sessions = session::Sessions::default();
    let mut builder = S3ServiceBuilder::new(object::Gateway::new(config.clone(), sessions.clone()));
    builder.set_auth(sessions.clone());
    builder.set_access(object::ReadAccess);
    let mut options = S3Config::default();
    options.allow_presigned_url = false;
    options.allow_post_signature = false;
    options.sig_v4_allowed_services = vec!["s3".into()];
    builder.set_config(Arc::new(StaticConfigProvider::new(Arc::new(options))));
    let endpoint = Endpoint {
        s3: builder.build(),
        sessions,
        cred: http_cred,
        config: config.clone(),
    };
    let slots = Arc::new(Semaphore::new(256));
    let listener = TcpListener::bind(config.listen).await?;
    eprintln!("Gateway listening on https://{}", listener.local_addr()?);
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (socket, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let endpoint = endpoint.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(10), acceptor.accept(socket)).await
            else {
                return;
            };
            let handshake = negotiate::Handshake::default();
            let service =
                service_fn(move |request| endpoint.clone().handle(request, handshake.clone()));
            if let Err(e) = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(15))
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                eprintln!("HTTP connection ended: {e}");
            }
        });
    }
}
