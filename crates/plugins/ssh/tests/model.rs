//! Exercises the untrusted SSH address boundary without contacting a host.

use infraternal_plugin_ssh::model::Destination;

#[test]
fn addresses_never_become_options_or_shell_syntax() {
    for text in [
        "user@host",
        "user@host:2222",
        "user@[::1]:22",
        "user@[2001:db8::1]",
        "user@10.0.0.1",
    ] {
        assert!(Destination::parse(text).is_ok(), "{text}");
    }
    for text in [
        "host",
        "-o@host",
        "user@-oProxyCommand=x",
        "user@host;touch x",
        "user@$(id)",
        "user@host:0",
        "user@host:65536",
        "user@host:+22",
        "user@host:22:23",
        "user@::1",
        "user@[::1]oops",
        "user@h\n-o",
        "user@host@host",
        "user name@host",
        "user@[x]",
    ] {
        assert!(Destination::parse(text).is_err(), "{text}");
    }
}
