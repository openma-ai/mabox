use std::env;
use std::io::{self, Read};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::thread;

use mabox_guest_agent::GuestAgent;
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockListener, VsockStream};

const GUEST_AGENT_PORT: u32 = 1024;
const HOST_PROXY_VSOCK_PORT: u32 = 1025;
const GUEST_INGRESS_VSOCK_PORT: u32 = 1026;
const DEFAULT_GUEST_PROXY_ADDR: &str = "127.0.0.1:8118";

fn resolve_proxy_addr(env_value: Option<&str>) -> Option<String> {
    match env_value {
        None => Some(DEFAULT_GUEST_PROXY_ADDR.to_owned()),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "0" {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
    }
}

fn splice_tcp_and_vsock(tcp: TcpStream, vsock_stream: VsockStream) {
    let _ = tcp.set_nodelay(true);
    let Ok(mut tcp_reader) = tcp.try_clone() else {
        return;
    };
    let mut tcp_writer = tcp;
    let Ok(mut vsock_reader) = vsock_stream.try_clone() else {
        return;
    };
    let mut vsock_writer = vsock_stream;

    let local_to_host = thread::spawn(move || {
        let _ = io::copy(&mut tcp_reader, &mut vsock_writer);
        let _ = vsock_writer.shutdown(Shutdown::Write);
    });
    let host_to_local = thread::spawn(move || {
        let _ = io::copy(&mut vsock_reader, &mut tcp_writer);
        let _ = tcp_writer.shutdown(Shutdown::Write);
    });

    let _ = local_to_host.join();
    let _ = host_to_local.join();
}

fn spawn_proxy_forwarder() {
    let env_val = env::var("MABOX_GUEST_PROXY_ADDR").ok();
    let Some(bind_addr) = resolve_proxy_addr(env_val.as_deref()) else {
        return;
    };
    thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(&bind_addr) else {
            return;
        };
        for incoming in listener.incoming() {
            let Ok(tcp) = incoming else {
                continue;
            };
            thread::spawn(move || {
                let host_addr = VsockAddr::new(VMADDR_CID_HOST, HOST_PROXY_VSOCK_PORT);
                if let Ok(vsock_stream) = VsockStream::connect(&host_addr) {
                    splice_tcp_and_vsock(tcp, vsock_stream);
                }
            });
        }
    });
}

fn spawn_ingress_listener() {
    thread::spawn(move || {
        let Ok(listener) =
            VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_INGRESS_VSOCK_PORT))
        else {
            return;
        };
        for incoming in listener.incoming() {
            let Ok(mut vsock_stream) = incoming else {
                continue;
            };
            thread::spawn(move || {
                let mut port_bytes = [0_u8; 2];
                if vsock_stream.read_exact(&mut port_bytes).is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_bytes);
                if target_port == 0 {
                    return;
                }
                if let Ok(tcp) = TcpStream::connect((Ipv4Addr::LOCALHOST, target_port)) {
                    splice_tcp_and_vsock(tcp, vsock_stream);
                }
            });
        }
    });
}

fn main() -> io::Result<()> {
    let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_AGENT_PORT))?;
    spawn_proxy_forwarder();
    spawn_ingress_listener();

    let agent = GuestAgent::default();
    for connection in listener.incoming() {
        let mut reader = match connection {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("mabox guest-agent accept failed: {error}");
                continue;
            }
        };
        let mut writer = match reader.try_clone() {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("mabox guest-agent stream clone failed: {error}");
                continue;
            }
        };
        let agent = agent.clone();
        thread::spawn(move || {
            if let Err(error) = agent.serve_one(&mut reader, &mut writer) {
                eprintln!("mabox guest-agent request failed: {error}");
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_GUEST_PROXY_ADDR, resolve_proxy_addr};

    #[test]
    fn proxy_addr_resolution_supports_default_override_and_disable() {
        assert_eq!(
            resolve_proxy_addr(None).as_deref(),
            Some(DEFAULT_GUEST_PROXY_ADDR)
        );
        assert_eq!(
            resolve_proxy_addr(Some("127.0.0.1:9999")).as_deref(),
            Some("127.0.0.1:9999")
        );
        assert_eq!(resolve_proxy_addr(Some("")), None);
        assert_eq!(resolve_proxy_addr(Some("   ")), None);
        assert_eq!(resolve_proxy_addr(Some("0")), None);
    }
}
