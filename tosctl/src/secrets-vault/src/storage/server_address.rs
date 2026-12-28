/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Which vault servers may be contacted, and over which scheme.
//!
//! Every request carries the access token and many carry key material, so
//! plain HTTP is accepted only when the server is on this machine. The rule is
//! applied to the parsed host of the URL that is requested, never to the
//! text, and again to every redirect. No error repeats the address: it can
//! hold credentials.
use crate::errors::error::VaultError;
use reqwest::{redirect, ClientBuilder, Url};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const LOCALHOST: &str = "localhost";
/// The number of redirects the HTTP client follows by default.
const MAX_REDIRECTS: usize = 10;
const PLAIN_HTTP_REFUSED: &str = "plain HTTP is accepted only for a vault server on this machine \
     (localhost or a loopback address); use https:// for any other server";

/// The parsed server address. Without a scheme, HTTPS is used.
pub fn parse_server_address(address: &str) -> Result<Url, VaultError> {
    let url = match address.split_once("://") {
        Some((scheme, _))
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") =>
        {
            return Err(VaultError::invalid_config_url(
                "the vault server address must start with https://, or with http:// for a server \
                 on this machine",
            ));
        }
        Some(_) => Url::parse(address),
        None => Url::parse(&format!("https://{address}")),
    }
    // The parser's reasons are fixed texts and quote no input.
    .map_err(|reason| {
        VaultError::invalid_config_url(format!("the vault server address is not valid: {reason}"))
    })?;

    if url.scheme() != "https" && !is_plain_http_to_this_machine(&url) {
        return Err(VaultError::invalid_config_url(PLAIN_HTTP_REFUSED));
    }
    Ok(url)
}

/// The HTTP client for the server at `address`.
pub fn build_client(address: &Url) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().redirect(redirect::Policy::custom(|attempt| {
        // The first of the previous URLs is the original request.
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("the vault server redirected too many times");
        }
        match check_redirect(attempt.previous(), attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    }));
    if address.scheme() != "https" {
        builder = stay_on_this_machine(builder, LOCALHOST);
    }
    builder.build().map_err(|error| error.without_url().into())
}

/// A server reached over HTTPS must not send the token on over plain HTTP, and
/// one on this machine must not send it over plain HTTP to another machine.
fn check_redirect(previous: &[Url], next: &Url) -> Result<(), &'static str> {
    if next.scheme() == "https" {
        return Ok(());
    }
    if previous.iter().any(|url| url.scheme() == "https") {
        return Err("the vault server redirected from HTTPS to plain HTTP");
    }
    if !is_plain_http_to_this_machine(next) {
        return Err("the vault server redirected to plain HTTP on another machine");
    }
    Ok(())
}

/// Keeps plain HTTP on this machine: a proxy from the environment would
/// receive the token, and `name` must not depend on a name server.
fn stay_on_this_machine(builder: ClientBuilder, name: &str) -> ClientBuilder {
    // Port 0 keeps the port of the requested URL.
    let addresses =
        [SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), SocketAddr::from((Ipv6Addr::LOCALHOST, 0))];
    builder.no_proxy().resolve_to_addrs(name, &addresses)
}

fn is_plain_http_to_this_machine(url: &Url) -> bool {
    // The parser leaves out user information, lower-cases names and turns
    // every spelling of an IPv4 address into the dotted form.
    let Some(host) = url.host_str() else {
        return false;
    };
    let literal = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    url.scheme() == "http"
        && match literal.parse::<IpAddr>() {
            Ok(address) => address.to_canonical().is_loopback(),
            Err(_) => host == LOCALHOST,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    #[test]
    fn plain_http_is_accepted_for_this_machine_only() {
        for address in [
            "http://localhost",
            "http://localhost:8200",
            "HTTP://LOCALHOST:8200",
            "http://127.0.0.1:8200",
            "http://127.8.9.1",
            "http://127.1:8200",
            "http://[::1]:8200",
            "http://[::ffff:127.0.0.1]:8200",
            "http://user:password@localhost:8200",
        ] {
            let url = parse_server_address(address)
                .unwrap_or_else(|error| panic!("{address} refused: {error}"));
            assert_eq!(url.scheme(), "http", "{address}");
        }
        for address in [
            "http://vault.example.com:8200",
            "HTTP://vault.example.com",
            "hTTp://10.0.0.1:8200",
            // Names and addresses that only look local.
            "http://localhost.example.com",
            "http://localhost.",
            "http://vault.localhost",
            "http://127.0.0.1.example.com",
            "http://127.0.0.1@vault.example.com",
            "http://localhost:8200@vault.example.com",
            "http://vault.example.com#@localhost",
            "http://vault.example.com/localhost",
            "http://0.0.0.0:8200",
            "http://[::]:8200",
            "http://[::2]:8200",
            "http://[::ffff:10.0.0.1]:8200",
        ] {
            let error = parse_server_address(address)
                .err()
                .unwrap_or_else(|| panic!("{address} accepted"))
                .to_string();
            assert!(error.contains("plain HTTP is accepted only"), "{address}: {error}");
        }
    }

    #[test]
    fn https_is_the_default_and_other_schemes_are_refused() {
        for address in [
            "vault.example.com:8200",
            "https://vault.example.com:8200",
            "HTTPS://vault.example.com:8200",
        ] {
            let url = parse_server_address(address).expect(address);
            assert_eq!((url.scheme(), url.host_str()), ("https", Some("vault.example.com")));
        }
        for address in ["ftp://localhost", "ht\ttp://localhost", "://localhost"] {
            let error = parse_server_address(address).expect_err(address).to_string();
            assert!(error.contains("must start with https://"), "{error}");
        }
    }

    #[test]
    fn address_errors_do_not_repeat_the_address() {
        for address in [
            "http://hidden-user:hidden-password@hidden-host:8200",
            "https://hidden-user:hidden-password@hidden-host:99999",
            "https://hidden host",
            "hidden-scheme://hidden-host",
        ] {
            let error = parse_server_address(address).expect_err(address);
            assert!(!format!("{error} {error:?}").contains("hidden"), "{error:?}");
        }
    }

    #[test]
    fn a_redirect_never_leads_to_plain_http_elsewhere() {
        let url = |text: &str| Url::parse(text).expect(text);
        let check = |from: &[&str], to: &str| {
            check_redirect(&from.iter().map(|text| url(text)).collect::<Vec<_>>(), &url(to))
        };
        assert!(check(&["https://a.example"], "https://b.example").is_ok());
        assert!(check(&["http://localhost"], "http://127.0.0.1:8200").is_ok());
        assert!(check(&["http://localhost"], "https://a.example").is_ok());

        assert!(check(&["https://a.example"], "http://a.example").is_err());
        assert!(check(&["https://a.example"], "http://localhost").is_err());
        assert!(check(&["http://localhost"], "http://a.example").is_err());
        assert!(check(&["http://localhost", "https://a.example"], "http://localhost").is_err());
    }

    #[tokio::test]
    async fn the_local_name_is_not_looked_up() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("connection");
            let mut request = [0u8; 1024];
            assert!(stream.read(&mut request).expect("request") > 0);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .expect("answer");
        });
        // A name no server can know: the request arrives only when the client
        // takes the address from the fixed list.
        let name = "vault-name.invalid";
        let client =
            stay_on_this_machine(reqwest::Client::builder(), name).build().expect("client");
        let answer = client.get(format!("http://{name}:{port}/")).send().await;
        assert_eq!(answer.expect("the local server answers").status().as_u16(), 204);
        server.join().expect("server");
    }
}
