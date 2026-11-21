use std::io;

use mabox_guest_agent::GuestAgent;
use vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener};

const GUEST_AGENT_PORT: u32 = 1024;

fn main() -> io::Result<()> {
    let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_AGENT_PORT))?;
    let agent = GuestAgent::default();
    for connection in listener.incoming() {
        let mut reader = connection?;
        let mut writer = reader.try_clone()?;
        if let Err(error) = agent.serve_one(&mut reader, &mut writer) {
            eprintln!("mabox guest-agent request failed: {error}");
        }
    }
    Ok(())
}
