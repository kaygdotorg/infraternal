//! The coordinator's grant key: it signs node permissions while the server runs,
//! including while the CA is locked [D416, D168], #580.
//!
//! The key and its certificate are one of the server's short-lived leaves
//! ([`crate::server_leaf`]): a fresh pair at every CA unlock and at half life,
//! durable on disk before it signs anything, and never older than one a node may
//! have seen. A node accepts a permission only from a certificate its CA issued
//! with the grant key name (contracts/node-service.md §1), so nothing else the
//! CA signs can mint one. A server that has no rotating CA directory (or has
//! never been unlocked) holds no grant key and issues no permission; clients
//! then use the server path.

use crate::server_leaf;
use infraternal_agent::remote_tls::Identity;
use infraternal_plugin_remote::node_permission::{self, Permission};
use openssl::x509::X509;
use std::sync::{Arc, PoisonError, RwLock};

/// The current key with the CA certificates a client verifies nodes against.
struct Current {
    identity: Identity,
    roots: Vec<X509>,
}

/// The signing handle every permission goes through. Empty until a grant key is
/// installed.
#[derive(Clone, Default)]
pub(crate) struct GrantKeys(
    Arc<RwLock<Option<Current>>>,
    /// What each admitted session may do on each node, and the ends to deliver.
    Arc<crate::node_sign_in::NodeEnds>,
);

/// A signed permission and what the client needs beside it.
// A build without the mesh has no node to permit. Its tests read every field but the
// generation, which only the mesh's permit audit reads.
#[cfg_attr(not(feature = "mesh"), allow(dead_code))]
pub(crate) struct Signed {
    /// The permission bytes (contracts/node-service.md §2).
    pub(crate) bytes: Vec<u8>,
    /// Its expiry, which the grant key's own end may have shortened.
    pub(crate) expires_at: u64,
    /// The connection bound as signed, which the grant key's own end may have
    /// shortened. The record of the permission keeps this value, not the one asked
    /// for, so the renewal is scheduled from what the node actually holds.
    pub(crate) stream_until: u64,
    /// The generation in the signed response, used to audit an admitted permit.
    pub(crate) generation: u64,
    /// The CA certificates a client verifies the node's certificate against.
    pub(crate) roots: Vec<X509>,
}

impl GrantKeys {
    /// The record of admitted sessions and the engine that ends them on nodes.
    pub(crate) fn ends(&self) -> &Arc<crate::node_sign_in::NodeEnds> {
        &self.1
    }

    /// Sign with `identity` from now on; `roots` are the machine CA's public
    /// certificates.
    pub(crate) fn install(&self, identity: Identity, roots: Vec<X509>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(Current { identity, roots });
        // Rows capped by the previous key wait for this publication event.
        self.1.poke();
    }

    /// The end of the current grant key certificate (Unix seconds); no later than
    /// this can be promised to a node. `0` when there is no key.
    pub(crate) fn certificate_end(&self) -> u64 {
        let current = self.0.read().unwrap_or_else(PoisonError::into_inner);
        current
            .as_ref()
            .and_then(|current| server_leaf::seconds(current.identity.certificate.not_after()).ok())
            .and_then(|end| u64::try_from(end).ok())
            .unwrap_or(0)
    }

    /// Sign `permission`, first shortening its expiry to the grant key
    /// certificate's own end. `None` when there is no key a node would accept at
    /// the permission's issue time, or the permission would already be over.
    #[cfg_attr(not(any(feature = "mesh", test)), allow(dead_code))]
    pub(crate) fn sign(&self, permission: Permission) -> Option<Signed> {
        self.sign_as(permission, false)
    }

    /// Sign `permission` as a renewal (its own signature domain, so it can never
    /// be presented as a permission). Shortened by the key's end as [`Self::sign`] does.
    #[cfg_attr(not(any(feature = "mesh", test)), allow(dead_code))]
    pub(crate) fn sign_renewal(&self, permission: Permission) -> Option<Signed> {
        self.sign_as(permission, true)
    }

    /// The signing shared by permissions and renewals.
    fn sign_as(&self, mut permission: Permission, renewal: bool) -> Option<Signed> {
        // Off until the signature and the listener's TLS meet D434.
        if !infraternal_plugin_api::direct_lane_enabled() {
            return None;
        }
        let current = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let current = current.as_ref()?;
        node_permission::verify_grant_key(
            &current.identity.certificate,
            &current.roots,
            permission.issued_at,
        )
        .ok()?;
        let end =
            u64::try_from(server_leaf::seconds(current.identity.certificate.not_after()).ok()?)
                .ok()?;
        permission.expires_at = permission.expires_at.min(end);
        // The connection bound never outlasts the key that signed it either.
        permission.stream_until = permission.stream_until.min(end);
        if permission.expires_at <= permission.issued_at {
            return None;
        }
        let sign = if renewal {
            node_permission::sign_renewal
        } else {
            node_permission::sign
        };
        let bytes = sign(
            &permission,
            &current.identity.certificate,
            &current.identity.key,
        )
        .ok()?;
        Some(Signed {
            bytes,
            expires_at: permission.expires_at,
            stream_until: permission.stream_until,
            generation: permission.generation,
            roots: current.roots.clone(),
        })
    }

    /// Prepare grant-key rotation only when the direct lane is enabled.
    /// The check comes before loading the retained key or preparing a timer.
    pub(crate) fn rotation_task(
        &self,
        rotation: server_leaf::Rotation,
        roots: Vec<X509>,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static + use<>> {
        self.rotation_task_if(
            infraternal_plugin_api::direct_lane_enabled(),
            rotation,
            roots,
        )
    }

    /// Prepare the task for the direct-lane setting selected by the build.
    fn rotation_task_if(
        &self,
        enabled: bool,
        rotation: server_leaf::Rotation,
        roots: Vec<X509>,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static + use<>> {
        enabled.then(|| self.keep(rotation, roots))
    }

    /// The task that keeps this handle supplied with a fresh grant key for as
    /// long as it runs, using `rotation`'s CA source and directory. The retained
    /// key serves at once, so a locked server signs after a restart.
    fn keep(
        &self,
        rotation: server_leaf::Rotation,
        roots: Vec<X509>,
    ) -> impl std::future::Future<Output = ()> + Send + 'static + use<> {
        let rotation = server_leaf::Rotation {
            kind: server_leaf::Kind::Grant,
            ..rotation
        };
        let retained = server_leaf::load_grant(&rotation.directory).unwrap_or_else(|_| {
            tracing::warn!("the retained grant key is unreadable; issuing a new one");
            None
        });
        let first = retained.map(|identity| {
            let certificate = identity.certificate.clone();
            self.install(identity, roots.clone());
            certificate
        });
        let keys = self.clone();
        server_leaf::run(rotation, first, move |identity| {
            keys.install(
                Identity {
                    certificate: identity.certificate.clone(),
                    key: identity.key.clone(),
                },
                roots.clone(),
            );
            Ok(())
        })
    }
}

/// Tests of the grant key handle and its rotation.
#[cfg(test)]
#[path = "grant_key_tests.rs"]
mod tests;
