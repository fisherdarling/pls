use std::time::Instant;

use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use color_eyre::eyre::Context;

use super::connection::{Connection, Time, Transport};
use crate::commands::Format;
use crate::components::connection::{print_tls_connection_with_certs, ConnectionWithCerts};

use super::{parse_host, Connect};

/// Connect to `cmd.host` over TCP, complete the TLS handshake, and print the
/// connection + certificate information.
pub(super) async fn run(cmd: &Connect, format: Format) -> color_eyre::Result<()> {
    let dns_start = Instant::now();
    let (hostname, addr) = parse_host(&cmd.host)?;
    let time_dns = dns_start.elapsed();
    tracing::info!("resolved {hostname} -> {addr} in {time_dns:?}, connecting via TCP");

    let connect_start = Instant::now();
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .with_context(|| format!("TCP connect to {hostname} ({addr})"))?;
    let time_connect = connect_start.elapsed();
    tracing::debug!("TCP established in {time_connect:?}");

    let mut connector_builder = if cmd.rpk {
        SslConnector::rpk_builder().context("building RPK SSL connector")?
    } else {
        SslConnector::builder(SslMethod::tls_client()).context("building SSL connector")?
    };

    if !cmd.rpk {
        connector_builder.set_verify(SslVerifyMode::NONE);
    }

    super::set_curves(&mut connector_builder, cmd.curves())?;

    let connector = connector_builder.build();

    // handle connection failure and print error to user:
    // todo(fisher): fix RPK connections. Are we required to set the raw public key?
    let tls_start = Instant::now();
    let config = connector
        .configure()
        .context("configuring TLS connection")?;
    let tls = tokio_boring::connect(config, &hostname, stream)
        .await
        .with_context(|| format!("TLS handshake with {hostname} ({addr})"))?;
    let time_tls = tls_start.elapsed();
    tracing::debug!(
        "TLS handshake completed in {time_tls:?}: {:?}, {}",
        tls.ssl().version_str(),
        tls.ssl().current_cipher().map(|c| c.name()).unwrap_or("?"),
    );

    let time = Time {
        dns: time_dns,
        connect: Some(time_connect),
        tls: time_tls,
    };

    let tls_connection = Connection::from((Transport::TCP, time, tls.ssl()));
    if !cmd.rpk {
        let ders = if cmd.chain {
            let chain = tls.ssl().peer_cert_chain().unwrap();
            chain.into_iter().map(|cert| cert.to_der()).collect()
        } else {
            vec![tls.ssl().peer_certificate().unwrap().to_der()]
        };
        let ders = ders
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .context("encoding peer certificates")?;
        let mut certs = super::parse_peer_certs(ders.iter().map(Vec::as_slice));

        if let Some(cert) = certs.first_mut() {
            cert.apply_verify_result(tls.ssl().verify_result().map_err(|e| e.to_string()));
        }

        if cmd.no_cert {
            certs.clear();
        }

        // todo: combine into a single function / output struct
        print_tls_connection_with_certs(
            ConnectionWithCerts {
                tls: tls_connection,
                certs,
            },
            format,
        )?;
    } else {
        println!("Connected to {}", hostname);
    }

    Ok(())
}
