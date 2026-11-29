//! Run the app's HTTPS relay entrance on the isolated core's TCP port 443.

#[cfg(target_os = "linux")]
/// Read a disposable PEM identity from standard input, then serve the production route.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{io::Read, path::PathBuf};
    let mut arguments = std::env::args_os().skip(1);
    let address = arguments.next().ok_or("missing listen address")?;
    let socket = arguments.next().ok_or("missing relay bridge path")?;
    let address = address
        .to_str()
        .ok_or("invalid listen address")?
        .parse::<std::net::SocketAddr>()?;
    let mut pem = Vec::new();
    std::io::stdin().read_to_end(&mut pem)?;
    let certificate = openssl::x509::X509::from_pem(&pem)?;
    let key = openssl::pkey::PKey::private_key_from_pem(&pem)?;
    let tls = axum_server::tls_openssl::OpenSSLConfig::from_der(
        &certificate.to_der()?,
        &key.private_key_to_der()?,
    )?;
    let app = infraternal_server::mesh_relay_proof_router(PathBuf::from(socket));
    let listener = std::net::TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    println!("ready");
    axum_server::from_tcp(listener)?
        .acceptor(axum_server::tls_openssl::OpenSSLAcceptor::new(tls))
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
/// The namespace fixture runs on Linux.
fn main() {}
