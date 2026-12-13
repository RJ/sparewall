//! sshd: optional listener restrictions (`management.listen.ssh`) and
//! whether the admin password is accepted over SSH as well as keys
//! (`management.ssh.password`). The image's sshd drop-in includes this
//! file before its own `PasswordAuthentication no`, and sshd keeps the
//! first value it reads. It is rendered either way, bootstrap included,
//! so that turning it off, or a revert, reloads sshd too.

use std::fmt::Write;

use sparewall_config::model::Document;

use crate::{Rendered, Service, Subsystem};

pub const UNIT: &str = "sshd.service";
pub const CONF: &str = "sparewall.conf";

fn add(out: &mut Rendered, password: bool) {
    let yes = if password { "yes" } else { "no" };
    let mut conf = format!("{}PasswordAuthentication {yes}\n", crate::HEADER);
    if let Some(addresses) = &out.meta.ssh_addresses {
        conf.push_str("ListenAddress 127.0.0.1\nListenAddress ::1\n");
        for address in addresses {
            writeln!(conf, "ListenAddress {address}").unwrap();
        }
    }
    out.add(Subsystem::Ssh, CONF, conf);
    out.meta.services.insert(
        "ssh".into(),
        Service {
            provider: "openssh".into(),
            unit: UNIT.into(),
            subsystem: Subsystem::Ssh,
            reload: true,
            restart_key: None,
            management: false,
            check: None,
        },
    );
}

pub(crate) fn render(doc: &Document, out: &mut Rendered) {
    add(out, doc.management.ssh.password);
}

pub(crate) fn render_bootstrap(out: &mut Rendered) {
    add(out, false);
}
