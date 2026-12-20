//! Confidential, idempotent delivery of one issuer's credential to a wallet.
//!
//! The wallet and issuer already share `K(u, i)`, agreed by X25519 under the
//! transaction namespace. A [`Request`] authenticates the complete scope (network,
//! issuer, designated proposer and account) under the channel half of that key. The
//! issuer answers with its deterministic [`Credential`] for that scope, sealed by
//! XChaCha20-Poly1305 under a key derived from the same channel key and scope, with
//! the scope as associated data. A retry returns the same credential under a fresh
//! random nonce. Nothing else is revealed: no root, mask or other account's material.
//!
//! The channel key is a keyed BLAKE3 PRF shared with ingress. Inputs here start
//! with a label that agrees with the local ingress label up to
//! `constantinople local-mac v1 ` and differs in the next byte; the original MAC's
//! inputs start with a zero byte. The two labels below differ from each other at a
//! fixed position and every field after them has a fixed width, so no PRF input is
//! shared between uses.

use super::{Credential, Network, Node, VALIDATORS};
use crate::{Mac, PublicKey, SharedKey};
use bytes::BufMut;
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use commonware_codec::{Buf, Copying, DecodeExt, Error, FixedSize, Read, ReadExt, Write};
use commonware_utils::Participant;
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

/// Most requests accepted in one `/enroll` body.
pub const MAX_ENROLL: usize = 4096;

/// Label of the request MAC.
const REQUEST: &[u8] = b"constantinople local-mac v1 enroll request";
/// Label of the reply's AEAD key.
const REPLY: &[u8] = b"constantinople local-mac v1 enroll reply";

const NONCE: usize = 24;
const TAG: usize = 16;
const CREDENTIAL: usize = Credential::SIZE;

// A proposer ordinal travels in one byte.
const _: () = assert!(VALIDATORS <= 1 << u8::BITS);

/// The network, issuer, designated proposer and account of one credential, each
/// at a fixed width.
struct Scope([u8; 32 + 4 + 4 + 32]);

impl Scope {
    fn new(network: Network, issuer: Participant, proposer: Participant, user: &PublicKey) -> Self {
        let mut scope = [0; 72];
        scope[..32].copy_from_slice(network.as_bytes());
        scope[32..36].copy_from_slice(&issuer.get().to_be_bytes());
        scope[36..40].copy_from_slice(&proposer.get().to_be_bytes());
        scope[40..].copy_from_slice(user.as_ref());
        Self(scope)
    }

    fn authenticate(&self, key: &SharedKey) -> Mac {
        key.channel.mac(&[REQUEST, &self.0])
    }

    fn cipher(&self, key: &SharedKey) -> XChaCha20Poly1305 {
        let secret = Zeroizing::new(*key.channel.mac(&[REPLY, &self.0]).as_bytes());
        XChaCha20Poly1305::new(&(*secret).into())
    }
}

/// A wallet's request for its credential from one issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    user: PublicKey,
    proposer: Participant,
    mac: Mac,
}

impl Request {
    /// Ask `issuer` for the credential of `user` with designated `proposer`, where
    /// `key` is the key `user` shares with `issuer`.
    ///
    /// # Panics
    ///
    /// Panics if `proposer` is outside the roster.
    pub fn new(
        network: Network,
        issuer: Participant,
        proposer: Participant,
        user: PublicKey,
        key: &SharedKey,
    ) -> Self {
        assert!(
            usize::from(proposer) < VALIDATORS,
            "proposer outside roster"
        );
        let mac = Scope::new(network, issuer, proposer, &user).authenticate(key);
        Self {
            user,
            proposer,
            mac,
        }
    }

    /// The account requesting a credential, whose shared key authenticates it.
    pub const fn user(&self) -> PublicKey {
        self.user
    }

    /// Decrypt `issuer`'s reply to this request.
    ///
    /// Returns `None` unless the reply was sealed by `issuer` in `network` for this
    /// account and proposer under `key`.
    pub fn open(
        &self,
        network: Network,
        issuer: Participant,
        key: &SharedKey,
        reply: &Reply,
    ) -> Option<Credential> {
        let scope = Scope::new(network, issuer, self.proposer, &self.user);
        let mut plaintext = Zeroizing::new(reply.ciphertext);
        scope
            .cipher(key)
            .decrypt_inout_detached(
                &XNonce::from(reply.nonce),
                &scope.0,
                plaintext.as_mut_slice().into(),
                &Tag::from(reply.tag),
            )
            .ok()?;
        Credential::decode(Copying(plaintext.as_slice())).ok()
    }
}

impl Write for Request {
    fn write(&self, buf: &mut impl BufMut) {
        self.user.write(buf);
        // Both constructors keep the ordinal below `VALIDATORS`.
        buf.put_u8(self.proposer.get() as u8);
        self.mac.write(buf);
    }
}

impl FixedSize for Request {
    const SIZE: usize = PublicKey::SIZE + u8::SIZE + Mac::SIZE;
}

impl Read for Request {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let user = PublicKey::read(buf)?;
        let proposer = u8::read(buf)?;
        if usize::from(proposer) >= VALIDATORS {
            return Err(Error::Invalid("Request", "proposer outside roster"));
        }
        let mac = Mac::read(buf)?;
        Ok(Self {
            user,
            proposer: Participant::new(proposer.into()),
            mac,
        })
    }
}

/// An issuer's sealed credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    nonce: [u8; NONCE],
    ciphertext: [u8; CREDENTIAL],
    tag: [u8; TAG],
}

impl Write for Reply {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.nonce);
        buf.put_slice(&self.ciphertext);
        buf.put_slice(&self.tag);
    }
}

impl FixedSize for Reply {
    const SIZE: usize = NONCE + CREDENTIAL + TAG;
}

impl Read for Reply {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            nonce: <[u8; NONCE]>::read(buf)?,
            ciphertext: <[u8; CREDENTIAL]>::read(buf)?,
            tag: <[u8; TAG]>::read(buf)?,
        })
    }
}

impl Node {
    /// Seal this issuer's credential for `request`, where `key` is the key this
    /// node shares with [`Request::user`].
    ///
    /// Returns `None` if the request is not authenticated for this network and
    /// issuer under `key`, names a proposer outside the roster, or the system
    /// has no randomness for the nonce. The credential depends only on the
    /// request's scope, so a retry reproduces it.
    pub fn issue(&self, request: &Request, key: &SharedKey) -> Option<Reply> {
        if usize::from(request.proposer) >= VALIDATORS {
            return None;
        }
        let scope = Scope::new(self.network(), self.me(), request.proposer, &request.user);
        if scope.authenticate(key) != request.mac {
            return None;
        }
        let mut nonce = [0; NONCE];
        SysRng.try_fill_bytes(&mut nonce).ok()?;

        // Encrypted in place, so the plaintext does not outlive this call.
        let mut ciphertext = [0; CREDENTIAL];
        self.credential(request.proposer, request.user)
            .write(&mut ciphertext.as_mut_slice());
        let tag = scope
            .cipher(key)
            .encrypt_inout_detached(
                &XNonce::from(nonce),
                &scope.0,
                ciphertext.as_mut_slice().into(),
            )
            .expect("credential fits one AEAD message");
        Some(Reply {
            nonce,
            ciphertext,
            tag: tag.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PrivateKey, local::NodeKeys};
    use commonware_codec::Encode;
    use commonware_utils::test_rng;

    const NAMESPACE: &[u8] = b"_CONSTANTINOPLE_TEST";

    struct Fixture {
        network: Network,
        validators: Vec<PrivateKey>,
        nodes: Vec<Node>,
        user: PrivateKey,
    }

    impl Fixture {
        /// A deployment whose roster identities depend on `seed`.
        fn new(seed: u8) -> Self {
            let mut rng = test_rng();
            let validators: Vec<_> = (0..VALIDATORS)
                .map(|_| PrivateKey::random(&mut rng))
                .collect();
            let roster: Vec<_> = validators
                .iter()
                .enumerate()
                .map(|(i, key)| {
                    let identity = [seed, i as u8].repeat(16).try_into().unwrap();
                    (identity, key.public_key())
                })
                .collect();
            let network = Network::new(&roster).unwrap();
            let nodes = NodeKeys::generate(&mut rng)
                .into_iter()
                .enumerate()
                .map(|(i, keys)| Node::new(network, Participant::from_usize(i), keys))
                .collect();
            let user = PrivateKey::random(&mut rng);
            Self {
                network,
                validators,
                nodes,
                user,
            }
        }

        /// The key the wallet holds for `issuer`.
        fn wallet(&self, issuer: usize) -> SharedKey {
            self.user
                .with_validator(NAMESPACE, &self.validators[issuer].public_key())
                .unwrap()
        }

        /// The key `issuer` derives for `user`.
        fn issuer(&self, issuer: usize, user: &PublicKey) -> SharedKey {
            self.validators[issuer].with_user(NAMESPACE, user).unwrap()
        }

        fn request(&self, issuer: usize, proposer: u32) -> Request {
            Request::new(
                self.network,
                Participant::from_usize(issuer),
                Participant::new(proposer),
                self.user.public_key(),
                &self.wallet(issuer),
            )
        }

        /// Issue as the server does, with the key of the claimed account.
        fn issue(&self, issuer: usize, request: &Request) -> Option<Reply> {
            self.nodes[issuer].issue(request, &self.issuer(issuer, &request.user()))
        }

        fn open(&self, issuer: usize, request: &Request, reply: &Reply) -> Option<Credential> {
            let key = self.wallet(issuer);
            request.open(self.network, Participant::from_usize(issuer), &key, reply)
        }
    }

    /// Decodes exactly the full encoding.
    fn assert_exact<T: DecodeExt<()>>(encoded: &[u8]) {
        assert!(T::decode(Copying(encoded)).is_ok());
        for len in 0..encoded.len() {
            assert!(
                T::decode(Copying(&encoded[..len])).is_err(),
                "truncated to {len}"
            );
        }
        let extended = [encoded, &[0]].concat();
        assert!(T::decode(Copying(&extended)).is_err());
    }

    #[test]
    fn issued_credentials_open_and_retries_match() {
        let f = Fixture::new(0);
        let user = f.user.public_key();
        for (issuer, proposer) in [(0, 0), (7, 3), (3, 7), (49, 0), (0, 49), (21, 21)] {
            // Both directions cross the wire.
            let request = Request::decode(f.request(issuer, proposer).encode()).unwrap();
            assert_eq!(request.user(), user);
            let first = Reply::decode(f.issue(issuer, &request).unwrap().encode()).unwrap();
            let retry = f.issue(issuer, &request).unwrap();
            assert_ne!(first.nonce, retry.nonce);
            assert_ne!(first.ciphertext, retry.ciphertext);

            let expected = f.nodes[issuer]
                .credential(Participant::new(proposer), user)
                .encode();
            assert_eq!(f.open(issuer, &request, &first).unwrap().encode(), expected);
            assert_eq!(f.open(issuer, &request, &retry).unwrap().encode(), expected);
        }
    }

    #[test]
    fn codec_is_exact() {
        let f = Fixture::new(0);
        let request = f.request(5, 9);
        let reply = f.issue(5, &request).unwrap();
        assert_eq!(Request::SIZE, 65);
        assert_eq!(Reply::SIZE, 24 + 672 + 16);
        assert_exact::<Request>(&request.encode());
        assert_exact::<Reply>(&reply.encode());
        assert_eq!(Request::decode(request.encode()).unwrap(), request);
        assert_eq!(Reply::decode(reply.encode()).unwrap(), reply);
    }

    #[test]
    fn invalid_proposers_are_rejected() {
        let f = Fixture::new(0);
        let mut encoded = f.request(2, 49).encode().to_vec();
        for proposer in [50, 51, 255] {
            encoded[PublicKey::SIZE] = proposer;
            assert!(Request::decode(Copying(&encoded)).is_err());
        }

        // Authenticated for an ordinal outside the roster, including one that a
        // one-byte truncation would alias to proposer 0.
        let user = f.user.public_key();
        for proposer in [50, 256, u32::MAX] {
            let proposer = Participant::new(proposer);
            let mac = Scope::new(f.network, Participant::new(2), proposer, &user)
                .authenticate(&f.wallet(2));
            assert_eq!(
                f.issue(
                    2,
                    &Request {
                        user,
                        proposer,
                        mac
                    }
                ),
                None
            );
        }
    }

    #[test]
    #[should_panic(expected = "proposer outside roster")]
    fn requests_need_a_roster_proposer() {
        Fixture::new(0).request(0, 50);
    }

    #[test]
    fn wrong_context_is_rejected() {
        let f = Fixture::new(0);
        let user = f.user.public_key();
        let request = f.request(4, 6);
        let reply = f.issue(4, &request).unwrap();
        assert!(f.open(4, &request, &reply).is_some());

        // Requests naming another network, issuer, proposer or account.
        let other = Fixture::new(1).network;
        assert_ne!(other, f.network);
        let key = f.wallet(4);
        let (four, five, six) = (
            Participant::new(4),
            Participant::new(5),
            Participant::new(6),
        );
        assert_eq!(
            f.issue(4, &Request::new(other, four, six, user, &key)),
            None
        );
        assert_eq!(
            f.issue(4, &Request::new(f.network, five, six, user, &key)),
            None
        );
        let moved = Request {
            proposer: Participant::new(7),
            ..request
        };
        assert_eq!(f.issue(4, &moved), None);
        let stranger = PrivateKey::random(&mut test_rng()).public_key();
        assert_eq!(
            f.issue(
                4,
                &Request {
                    user: stranger,
                    ..request
                }
            ),
            None
        );

        // The reply opens only in its own scope.
        assert!(request.open(other, four, &key, &reply).is_none());
        assert!(request.open(f.network, five, &key, &reply).is_none());
        assert!(f.open(4, &moved, &reply).is_none());
        assert!(f.open(4, &f.request(4, 7), &reply).is_none());
    }

    #[test]
    fn wrong_keys_are_rejected() {
        let f = Fixture::new(0);
        let request = f.request(8, 1);
        let reply = f.issue(8, &request).unwrap();

        // The issuer holds another account's key or another chain's key, or the
        // request is replayed to another issuer.
        let other = PrivateKey::random(&mut test_rng()).public_key();
        let foreign = f.validators[8]
            .with_user(b"other", &request.user())
            .unwrap();
        assert_eq!(f.nodes[8].issue(&request, &f.issuer(8, &other)), None);
        assert_eq!(f.nodes[8].issue(&request, &foreign), None);
        assert_eq!(f.issue(9, &request), None);

        // Only the key shared with this issuer opens the reply.
        let issuer = Participant::new(8);
        for key in [f.wallet(9), f.issuer(8, &other), foreign] {
            assert!(request.open(f.network, issuer, &key, &reply).is_none());
        }
    }

    #[test]
    fn tampering_is_rejected() {
        let f = Fixture::new(0);
        let request = f.request(3, 11);
        let reply = f.issue(3, &request).unwrap();

        let encoded = reply.encode();
        for i in 0..encoded.len() {
            for flip in [0x01, 0x80] {
                let mut tampered = encoded.to_vec();
                tampered[i] ^= flip;
                let tampered = Reply::decode(Copying(&tampered)).unwrap();
                assert!(f.open(3, &request, &tampered).is_none(), "reply byte {i}");
            }
        }

        let encoded = request.encode();
        for i in 0..encoded.len() {
            let mut tampered = encoded.to_vec();
            tampered[i] ^= 0x01;
            if let Ok(tampered) = Request::decode(Copying(&tampered)) {
                assert_eq!(f.issue(3, &tampered), None, "request byte {i}");
            }
        }
    }

    #[test]
    fn labels_are_separated() {
        let ingress: &[u8] = b"constantinople local-mac v1 ingress";
        for (a, b) in [(REQUEST, REPLY), (REQUEST, ingress), (REPLY, ingress)] {
            let shared = a.iter().zip(b).take_while(|(x, y)| x == y).count();
            assert!(shared < a.len().min(b.len()));
        }
        assert!(REQUEST[0] != 0 && REPLY[0] != 0);
    }
}
