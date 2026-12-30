// SPDX-License-Identifier: GPL-2.0-only
//! Explicit hardware tests. No personal profiles or keyrings.
use super::*;
use nekodrop_openpgp_account::{admin, managed, windows::Pending, RecoveryCode};

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn handshake(a: &Context, b: &Context) -> io::Result<(Peer, Peer)> {
    let (left, right) = tokio::io::duplex(65536);
    let connector = tokio_rustls::TlsConnector::from(a.client.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(b.server.clone());
    let (mut client, mut server) = tokio::try_join!(
        connector.connect(ServerName::try_from("peer.invalid").unwrap(), left),
        acceptor.accept(right)
    )?;
    let cs = session(client.get_ref().1)?;
    let ss = session(server.get_ref().1)?;
    let peers = tokio::try_join!(
        exchange_with(&mut client, cs, false, a),
        exchange_with(&mut server, ss, true, b)
    )?;
    client.write_all(b"request").await?;
    client.flush().await?;
    let mut buf = [0; 7];
    server.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"request");
    server.write_all(b"reply").await?;
    server.flush().await?;
    client.read_exact(&mut buf[..5]).await?;
    assert_eq!(&buf[..5], b"reply");
    Ok(peers)
}

async fn probe_bytes(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    server: bool,
) -> io::Result<()> {
    let mut buf = vec![0u8; 65536];
    let (out, expected) = if server { (0x53, 0x43) } else { (0x43, 0x53) };
    for send in [!server, server] {
        if send {
            buf.fill(out);
            stream.write_all(&buf).await?;
            stream.flush().await?;
        } else {
            stream.read_exact(&mut buf).await?;
            if buf.iter().any(|&byte| byte != expected) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "manual two-PC probe; requires explicit private IPv4 endpoints"]
async fn disposable_two_pc() -> io::Result<()> {
    use std::net::Ipv4Addr;
    let address = |name| -> io::Result<Ipv4Addr> {
        let ip: Ipv4Addr = std::env::var(name)
            .map_err(|_| invalid())?
            .parse()
            .map_err(|_| invalid())?;
        if !ip.is_private() && !ip.is_loopback() {
            return Err(invalid());
        }
        Ok(ip)
    };
    let local_ip = address("OTI_TEST_LOCAL")?;
    let remote_ip = address("OTI_TEST_PEER")?;
    let server = match std::env::var("OTI_TEST_ROLE").as_deref() {
        Ok("listen") => true,
        Ok("connect") => false,
        _ => return Err(invalid()),
    };
    let path = std::env::temp_dir().join(format!("oti-lab-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&path)?;
    let scratch = Scratch(path);
    let pending = Pending::begin()?;
    let ctx = {
        let key = admin::AdminKey::generate();
        let (account, vault) =
            admin::create_primary(&RecoveryCode::generate(), &key).map_err(|_| invalid())?;
        let cert = profile::bind_local(&account, &vault, &key, &pending).map_err(|_| invalid())?;
        Context::new(&cert, pending.enrollment_signer()?, scratch.0.clone())?
    };
    let port = 49783;
    let show = |label: &str, fp: &[u8]| {
        let text: String = fp.iter().map(|b| format!("{b:02X}")).collect();
        println!("{label}: {text}");
    };
    show("LOCAL", fp_bytes(&ctx.device));
    let run = async {
        if server {
            let listener = tokio::net::TcpListener::bind((local_ip, port)).await?;
            println!("READY {local_ip}:{port}");
            let (socket, addr) = listener.accept().await?;
            drop(listener);
            if addr.ip() != remote_ip {
                return Err(invalid());
            }
            let mut tls = tokio_rustls::TlsAcceptor::from(ctx.server.clone())
                .accept(socket)
                .await?;
            let s = session(tls.get_ref().1)?;
            let peer = exchange_with(&mut tls, s, true, &ctx).await?;
            show("REMOTE", fp_bytes(&peer.device));
            probe_bytes(&mut tls, true).await?;
        } else {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind((local_ip, 0).into())?;
            let socket = socket.connect((remote_ip, port).into()).await?;
            let mut tls = tokio_rustls::TlsConnector::from(ctx.client.clone())
                .connect(ServerName::try_from("peer.invalid").unwrap(), socket)
                .await?;
            let s = session(tls.get_ref().1)?;
            let peer = exchange_with(&mut tls, s, false, &ctx).await?;
            show("REMOTE", fp_bytes(&peer.device));
            probe_bytes(&mut tls, false).await?;
        }
        Ok::<_, io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(150), run)
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    println!("PASS: TLS 1.3 + OTI Ready + 65536 bytes each way; compare LOCAL and REMOTE across both PCs");
    Ok(())
}

#[tokio::test]
#[ignore = "creates isolated GnuPG keys and imports a disposable TPM key; no network"]
async fn disposable_external_v4_pair() -> io::Result<()> {
    use std::process::Command;
    let gpg = std::env::var_os("OTI_GPG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "C:/Other Software/GnuPG/bin/gpg.exe".into());
    let path = std::env::temp_dir().join(format!("oti-v4-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&path)?;
    let scratch = Scratch(path);
    let home = scratch.0.join("home");
    std::fs::create_dir(&home)?;
    let home_arg = home.to_str().ok_or_else(invalid)?;
    let pw = "one-time-oti-v4-fixture";
    let run = |args: &[&str]| -> io::Result<Vec<u8>> {
        let output = Command::new(&gpg)
            .args([
                "--homedir",
                home_arg,
                "--no-options",
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                pw,
            ])
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "disposable gpg: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(output.stdout)
    };
    let list = || -> io::Result<Vec<String>> {
        Ok(String::from_utf8(run(&["--with-colons", "--list-keys"])?)
            .map_err(|_| invalid())?
            .lines()
            .filter_map(|line| {
                line.strip_prefix("fpr:")?
                    .split(':')
                    .nth(8)
                    .map(str::to_owned)
            })
            .collect())
    };
    let fixture = (|| -> io::Result<_> {
        run(&[
            "--quick-generate-key",
            "OTI Disposable <oti-v4@example.invalid>",
            "ed25519",
            "cert",
            "1d",
        ])?;
        let owner = list()?.into_iter().next().ok_or_else(invalid)?;
        run(&["--quick-add-key", &owner, "nistp256", "auth", "1d"])?;
        let device = list()?.into_iter().nth(1).ok_or_else(invalid)?;
        let public = run(&["--export", &owner])?;
        // The fixture is encrypted, disposable and never written as a separate export file.
        let secret = run(&["--export-secret-subkeys", &format!("{device}!")])?;
        let owner = hex::decode(owner).map_err(|_| invalid())?;
        let device = hex::decode(device).map_err(|_| invalid())?;
        let (checked, imported) = external::import_v4_export(&public, &secret, &owner, &device, pw)
            .map_err(|_| invalid())?;
        Ok((public, owner, device, checked, imported.seal()?))
    })();
    let _ = Command::new(gpg.with_file_name("gpgconf.exe"))
        .args(["--homedir", home_arg, "--kill", "all"])
        .output();
    let (public, owner, device, checked, sealed) = fixture?;
    let make = |name: &str| -> io::Result<Context> {
        let signer = external::open_imported_signer(&checked, &sealed).map_err(|_| invalid())?;
        Context::new_external(&public, &owner, &device, signer, scratch.0.join(name))
    };
    let a = make("a")?;
    let b = make("b")?;
    let (left, right) = tokio::time::timeout(Duration::from_secs(20), handshake(&a, &b)).await??;
    for peer in [left, right] {
        assert_eq!(fp_bytes(&peer.account), owner);
        assert_eq!(fp_bytes(&peer.device), device);
    }

    // Test cross-version authentication under explicit fingerprint pins too.
    use nekodrop_openpgp_account::{contacts, primary};
    struct Primary(nekodrop_appleid_tpm::KeyId);
    impl Drop for Primary {
        fn drop(&mut self) {
            let _ = primary::delete_tpm_primary(self.0.as_str().as_bytes());
        }
    }
    let (id, _, certificate, signer) =
        primary::create_tpm_primary_certificate().map_err(|_| invalid())?;
    let _primary = Primary(id);
    let pending = Pending::begin()?;
    let bound = primary::bind_device(
        &certificate,
        pending.public_key(),
        &signer,
        now() as u32 + 3600,
    )
    .map_err(|_| invalid())?;
    let managed = Context::new(&bound, pending.enrollment_signer()?, scratch.0.join("v6"))?;
    contacts::import_contact(&a.root, &bound, None, Some(false)).map_err(|_| invalid())?;
    contacts::import_contact(&managed.root, &public, None, Some(false)).map_err(|_| invalid())?;
    for (local, peer) in [(&a, &managed), (&managed, &a)] {
        let (remote, incoming) =
            tokio::time::timeout(Duration::from_secs(20), handshake(local, peer)).await??;
        assert_eq!(remote.account, peer.primary);
        assert_eq!(incoming.account, local.primary);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "creates two disposable TPM keys; uses only an in-memory transport"]
async fn disposable_tpm_pair() {
    let path = std::env::temp_dir().join(format!("oti-pair-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let main = managed::create_main("admin-pw", false).unwrap();
    let export = managed::export_new_device(
        &main.certificate,
        &main.primary_sealed,
        &main.password_proof,
        "admin-pw",
        "device-pw",
    )
    .unwrap();
    let device = managed::import_device(&export.export, "device-pw").unwrap();
    let cert = export.updated_certificate;
    let signer_a =
        managed::open_device_signer(&cert, &main.device_sealed, &main.device_fingerprint).unwrap();
    let signer_b = managed::open_device_signer(
        &device.certificate,
        &device.device_sealed,
        &device.device_fingerprint,
    )
    .unwrap();
    let root_a = scratch.0.join("a");
    let root_b = scratch.0.join("b");
    std::fs::create_dir(&root_a).unwrap();
    std::fs::create_dir(&root_b).unwrap();
    write_public_certificate(&root_a, &cert).unwrap();
    write_public_certificate(&root_b, &device.certificate).unwrap();
    let a = Context::new_managed(&cert, &main.device_fingerprint, signer_a, root_a).unwrap();
    let b = Context::new_managed(
        &device.certificate,
        &device.device_fingerprint,
        signer_b,
        root_b,
    )
    .unwrap();
    let updated = managed::export_new_device(
        &cert,
        &main.primary_sealed,
        &main.password_proof,
        "admin-pw",
        "device-pw",
    )
    .unwrap()
    .updated_certificate;
    // Simulate a main device signing a new binding while its worker is running.
    write_public_certificate(&a.root, &updated).unwrap();
    assert_ne!(a.device, b.device);
    for (first, second) in [(&a, &b), (&b, &a)] {
        let (peer, remote) =
            tokio::time::timeout(Duration::from_secs(20), handshake(first, second))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(peer.device, second.device);
        assert_eq!(remote.device, first.device);
        assert_eq!(peer.account, first.primary);
        assert_eq!(read_public_certificate(&b.root).unwrap(), updated);
    }
    assert!(!contacts::is_device_extension(&updated, &cert, now() as u32).unwrap());
}
