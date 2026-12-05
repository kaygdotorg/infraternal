//! The mesh never takes a name space of the public DNS as its suffix (#723, D165).
#![allow(clippy::unwrap_used)]

use infraternal_mesh::{model::validate_dns, names::NameTable};

/// Settings, a new name table and a suffix change all refuse each public name space.
#[test]
fn public_name_spaces_are_refused_as_a_mesh_suffix() {
    for public in [
        "com",
        "org",
        "net",
        "dev",
        "uk",
        "co.uk",
        "org.uk",
        "com.au",
        "co.in",
        "net.nz",
        "arpa",
        "in-addr.arpa",
        "10.in-addr.arpa",
        "ip6.arpa",
    ] {
        assert!(validate_dns(public, false).is_err(), "{public}");
        assert!(NameTable::new(public.to_owned()).is_err(), "{public}");
        let mut table = NameTable::new("internal".to_owned()).unwrap();
        assert!(table.set_suffix(public.to_owned()).is_err(), "{public}");
    }
}

/// Private zones and registered domains stay usable, and a one-label machine name is unaffected.
#[test]
fn private_and_owned_domains_are_accepted() {
    for own in [
        "internal",
        "home.arpa",
        "mesh.home.arpa",
        "vpn.example.org",
        "kayg.org",
        "ssh.kayg.org",
        "example.co.uk",
        "lab.internal",
        "co.example.org",
    ] {
        assert_eq!(validate_dns(own, false), Ok(()), "{own}");
    }
    // A host label is not a suffix: one label stays valid for a machine name.
    assert_eq!(validate_dns("com", true), Ok(()));
}
