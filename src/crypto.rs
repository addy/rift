//! Pairing handshake: CPace (balanced PAKE over ristretto255) combined with
//! ML-KEM-1024, bound to the underlying QUIC/TLS session.
//!
//! The handshake is three fixed-size messages on the control stream:
//!
//! ```text
//! receiver -> sender   ClientHello   magic | cpace_msg_a (sid | Ya) | mlkem_pk
//! sender -> receiver   ServerHello   cpace_msg_b (Yb) | cpace_tag_b | mlkem_ct | confirm_s
//! receiver -> sender   ClientFinish  cpace_tag_a | confirm_r
//! ```
//!
//! Session keys are `HKDF-SHA512(salt = transcript_hash, ikm = cpace_isk || mlkem_ss)`.
//! An attacker needs the pairing secret to learn `cpace_isk` (one online guess
//! per handshake), and a recorded session stays confidential against a future
//! quantum computer as long as ML-KEM holds, because `mlkem_ss` is mixed in.

use std::fmt;

use anyhow::{Result, anyhow, bail};
use libcrux_ml_kem::mlkem1024;
use pake_cpace::{CPace, ChannelIdentifier, NoAD, SessionAD, UnverifiedNegotiation};
use ring::{
    digest, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::{Zeroize, Zeroizing};

use crate::PROTOCOL;

const MAGIC: &[u8; 5] = b"RIFT\x01";
const CPACE_MSG_A_LEN: usize = 48; // 16-byte session id + 32-byte point
const CPACE_MSG_B_LEN: usize = 32;
const CPACE_TAG_LEN: usize = 64;
const KEM_PK_LEN: usize = 1568;
const KEM_CT_LEN: usize = 1568;
const CONFIRM_LEN: usize = 64;

pub const CLIENT_HELLO_LEN: usize = MAGIC.len() + CPACE_MSG_A_LEN + KEM_PK_LEN;
pub const SERVER_HELLO_LEN: usize = CPACE_MSG_B_LEN + CPACE_TAG_LEN + KEM_CT_LEN + CONFIRM_LEN;
pub const CLIENT_FINISH_LEN: usize = CPACE_TAG_LEN + CONFIRM_LEN;

/// The peer did not prove knowledge of the pairing secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthFailed;

impl fmt::Display for AuthFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pairing failed: the other side does not have the same code")
    }
}

impl std::error::Error for AuthFailed {}

/// Values both sides must agree on for the handshake to succeed. They tie the
/// PAKE to this particular QUIC connection, so a machine-in-the-middle that
/// terminates TLS on both legs cannot relay the handshake.
#[derive(Clone)]
pub struct Binding {
    pub receiver_id: [u8; 32],
    pub sender_id: [u8; 32],
    /// TLS exporter value (RFC 5705 / RFC 9266 style) of the QUIC connection.
    pub exporter: [u8; 32],
}

/// Directional AEAD keys for the record layer.
pub struct SessionKeys {
    pub sender_to_receiver: Zeroizing<[u8; 32]>,
    pub receiver_to_sender: Zeroizing<[u8; 32]>,
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new().fill(&mut out).map_err(|_| anyhow!("the system random number generator failed"))?;
    Ok(out)
}

struct OutLen(usize);

impl hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// One-shot HKDF-SHA512 (extract then expand).
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA512, salt).extract(ikm);
    expand(&prk, info, out);
}

fn expand(prk: &hkdf::Prk, info: &[u8], out: &mut [u8]) {
    prk.expand(&[info], OutLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output length is within bounds");
}

fn transcript_hash(client_hello: &[u8], server_msg: &[u8], kem_ct: &[u8], b: &Binding) -> [u8; 64] {
    let mut ctx = digest::Context::new(&digest::SHA512);
    let parts: [&[u8]; 7] =
        [b"rift/1 transcript", client_hello, server_msg, kem_ct, &b.receiver_id, &b.sender_id, &b.exporter];
    for part in parts {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

struct Derived {
    keys: SessionKeys,
    confirm_sender: hmac::Key,
    confirm_receiver: hmac::Key,
}

fn derive(isk: &[u8; 64], kem_ss: &[u8; 32], transcript: &[u8; 64]) -> Derived {
    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..64].copy_from_slice(isk);
    ikm[64..].copy_from_slice(kem_ss);
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA512, transcript).extract(&ikm[..]);

    let mut s2r = Zeroizing::new([0u8; 32]);
    let mut r2s = Zeroizing::new([0u8; 32]);
    let mut cs = Zeroizing::new([0u8; 64]);
    let mut cr = Zeroizing::new([0u8; 64]);
    expand(&prk, b"rift/1 key sender->receiver", &mut s2r[..]);
    expand(&prk, b"rift/1 key receiver->sender", &mut r2s[..]);
    expand(&prk, b"rift/1 confirm sender", &mut cs[..]);
    expand(&prk, b"rift/1 confirm receiver", &mut cr[..]);

    Derived {
        keys: SessionKeys { sender_to_receiver: s2r, receiver_to_sender: r2s },
        confirm_sender: hmac::Key::new(hmac::HMAC_SHA512, &cs[..]),
        confirm_receiver: hmac::Key::new(hmac::HMAC_SHA512, &cr[..]),
    }
}

fn channel_id<'a>(b: &'a Binding, extra: &'a [&'a [u8]; 2]) -> ChannelIdentifier<'a> {
    ChannelIdentifier { id_a: &b.receiver_id, id_b: &b.sender_id, extra_context: extra }
}

/// Receiver side of the handshake (it dials, so it speaks first).
pub struct Initiator {
    cpace: CPace,
    kem_sk: mlkem1024::MlKem1024PrivateKey,
    hello: Vec<u8>,
    binding: Binding,
}

impl Initiator {
    pub fn start(password: &[u8], binding: Binding) -> Result<Self> {
        let session_id: [u8; 16] = random()?;
        let extra = [PROTOCOL, &binding.exporter[..]];
        let cpace =
            CPace::new(&session_id, password, &channel_id(&binding, &extra), &SessionAD { session_id })
                .map_err(|_| anyhow!("the system random number generator failed"))?;

        let mut seed = Zeroizing::new(random::<64>()?);
        let (kem_sk, kem_pk) = mlkem1024::generate_key_pair(*seed).into_parts();
        seed.zeroize();

        let mut hello = Vec::with_capacity(CLIENT_HELLO_LEN);
        hello.extend_from_slice(MAGIC);
        hello.extend_from_slice(cpace.message());
        hello.extend_from_slice(kem_pk.as_slice());
        debug_assert_eq!(hello.len(), CLIENT_HELLO_LEN);

        Ok(Self { cpace, kem_sk, hello, binding })
    }

    pub fn client_hello(&self) -> &[u8] {
        &self.hello
    }

    /// Checks the sender's reply. On success returns the session keys and the
    /// `ClientFinish` message that proves our side to the sender.
    pub fn finish(self, server_hello: &[u8]) -> Result<(SessionKeys, Vec<u8>)> {
        if server_hello.len() != SERVER_HELLO_LEN {
            bail!("malformed handshake reply");
        }
        let (msg_b, rest) = server_hello.split_at(CPACE_MSG_B_LEN);
        let (tag_b, rest) = rest.split_at(CPACE_TAG_LEN);
        let (kem_ct, confirm_s) = rest.split_at(KEM_CT_LEN);

        let (negotiation, _) =
            self.cpace.initiator_process_message::<NoAD>(msg_b.to_vec()).map_err(|_| AuthFailed)?;
        let our_tag = negotiation.tag();
        let isk = Zeroizing::new(negotiation.verify_tag(tag_b).map_err(|_| AuthFailed)?);

        let ct = mlkem1024::MlKem1024Ciphertext::try_from(kem_ct)
            .map_err(|_| anyhow!("malformed handshake reply"))?;
        let kem_ss = Zeroizing::new(mlkem1024::decapsulate(&self.kem_sk, &ct));

        let transcript = transcript_hash(&self.hello, msg_b, kem_ct, &self.binding);
        let derived = derive(&isk, &kem_ss, &transcript);
        hmac::verify(&derived.confirm_sender, &transcript, confirm_s).map_err(|_| AuthFailed)?;

        let mut finish = Vec::with_capacity(CLIENT_FINISH_LEN);
        finish.extend_from_slice(&our_tag);
        finish.extend_from_slice(hmac::sign(&derived.confirm_receiver, &transcript).as_ref());
        Ok((derived.keys, finish))
    }
}

/// Sender side of the handshake.
pub struct Responder {
    negotiation: UnverifiedNegotiation,
    derived: Derived,
    transcript: [u8; 64],
}

impl Responder {
    /// Processes a `ClientHello` and produces the `ServerHello`.
    ///
    /// Sending the returned message spends one password guess for whoever is
    /// on the other end, so callers must rate-limit how often they do that.
    pub fn respond(client_hello: &[u8], password: &[u8], binding: &Binding) -> Result<(Self, Vec<u8>)> {
        if client_hello.len() != CLIENT_HELLO_LEN || &client_hello[..MAGIC.len()] != MAGIC {
            bail!("peer speaks a different protocol or version");
        }
        let (msg_a, kem_pk) = client_hello[MAGIC.len()..].split_at(CPACE_MSG_A_LEN);

        let pk = mlkem1024::MlKem1024PublicKey::try_from(kem_pk)
            .map_err(|_| anyhow!("malformed handshake message"))?;
        if !mlkem1024::validate_public_key(&pk) {
            bail!("peer sent an invalid ML-KEM public key");
        }

        let (processed, ad) = CPace::responder_process_message::<SessionAD>(msg_a.to_vec())
            .map_err(|_| anyhow!("malformed handshake message"))?;
        let extra = [PROTOCOL, &binding.exporter[..]];
        let ctx = CPace::new(&ad.session_id, password, &channel_id(binding, &extra), &NoAD {})
            .map_err(|_| anyhow!("the system random number generator failed"))?;
        let negotiation =
            processed.finish(ctx).map_err(|_| anyhow!("peer sent an invalid key-exchange value"))?;

        let mut coins = Zeroizing::new(random::<32>()?);
        let (ct, kem_ss) = mlkem1024::encapsulate(&pk, *coins);
        coins.zeroize();
        let kem_ss = Zeroizing::new(kem_ss);

        let transcript = transcript_hash(client_hello, negotiation.own_message(), ct.as_slice(), binding);
        let derived = derive(&negotiation.isk, &kem_ss, &transcript);

        let mut reply = Vec::with_capacity(SERVER_HELLO_LEN);
        reply.extend_from_slice(negotiation.own_message());
        reply.extend_from_slice(&negotiation.tag());
        reply.extend_from_slice(ct.as_slice());
        reply.extend_from_slice(hmac::sign(&derived.confirm_sender, &transcript).as_ref());
        debug_assert_eq!(reply.len(), SERVER_HELLO_LEN);

        Ok((Self { negotiation, derived, transcript }, reply))
    }

    /// Verifies the receiver's `ClientFinish`. Only after this returns `Ok`
    /// may anything be sent under the session keys.
    pub fn finish(self, client_finish: &[u8]) -> Result<SessionKeys> {
        if client_finish.len() != CLIENT_FINISH_LEN {
            bail!("malformed handshake message");
        }
        let (tag_a, confirm_r) = client_finish.split_at(CPACE_TAG_LEN);
        let mut isk = self.negotiation.verify_tag(tag_a).map_err(|_| AuthFailed)?;
        isk.zeroize();
        hmac::verify(&self.derived.confirm_receiver, &self.transcript, confirm_r).map_err(|_| AuthFailed)?;
        Ok(self.derived.keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding {
        Binding { receiver_id: [1; 32], sender_id: [2; 32], exporter: [3; 32] }
    }

    fn run(pw_r: &[u8], pw_s: &[u8], br: Binding, bs: Binding) -> (Result<SessionKeys>, Result<SessionKeys>) {
        let init = Initiator::start(pw_r, br).unwrap();
        let (resp, server_hello) = Responder::respond(init.client_hello(), pw_s, &bs).unwrap();
        match init.finish(&server_hello) {
            Ok((keys, fin)) => (Ok(keys), resp.finish(&fin)),
            Err(e) => (Err(e), resp.finish(&[0u8; CLIENT_FINISH_LEN])),
        }
    }

    fn is_auth_failure(r: &Result<SessionKeys>) -> bool {
        matches!(r, Err(e) if e.downcast_ref::<AuthFailed>().is_some())
    }

    #[test]
    fn matching_code_agrees_on_keys() {
        let (r, s) = run(b"7-ocean-tiger", b"7-ocean-tiger", binding(), binding());
        let (r, s) = (r.unwrap(), s.unwrap());
        assert_eq!(*r.sender_to_receiver, *s.sender_to_receiver);
        assert_eq!(*r.receiver_to_sender, *s.receiver_to_sender);
        assert_ne!(*r.sender_to_receiver, *r.receiver_to_sender);
        assert_ne!(*r.sender_to_receiver, [0u8; 32]);
    }

    #[test]
    fn keys_are_fresh_per_session() {
        let (a, _) = run(b"pw", b"pw", binding(), binding());
        let (b, _) = run(b"pw", b"pw", binding(), binding());
        assert_ne!(*a.unwrap().sender_to_receiver, *b.unwrap().sender_to_receiver);
    }

    #[test]
    fn wrong_code_fails_on_both_sides() {
        let (r, s) = run(b"7-ocean-tiger", b"7-ocean-tigre", binding(), binding());
        assert!(is_auth_failure(&r));
        assert!(is_auth_failure(&s));
    }

    #[test]
    fn different_tls_session_fails() {
        // What a relaying machine-in-the-middle would cause: each side sees a
        // different TLS exporter value.
        let mut other = binding();
        other.exporter = [9; 32];
        let (r, s) = run(b"pw", b"pw", binding(), other);
        assert!(is_auth_failure(&r));
        assert!(is_auth_failure(&s));
    }

    #[test]
    fn different_endpoint_identity_fails() {
        let mut other = binding();
        other.sender_id = [7; 32];
        let (r, _) = run(b"pw", b"pw", binding(), other);
        assert!(is_auth_failure(&r));
    }

    #[test]
    fn tampered_kem_ciphertext_is_detected() {
        let init = Initiator::start(b"pw", binding()).unwrap();
        let (_resp, mut server_hello) = Responder::respond(init.client_hello(), b"pw", &binding()).unwrap();
        server_hello[CPACE_MSG_B_LEN + CPACE_TAG_LEN + 10] ^= 1;
        let err = init.finish(&server_hello).err().unwrap();
        assert!(err.downcast_ref::<AuthFailed>().is_some());
    }

    #[test]
    fn tampered_kem_public_key_is_detected() {
        let init = Initiator::start(b"pw", binding()).unwrap();
        let mut hello = init.client_hello().to_vec();
        // Flip a bit in the seed part of the public key (always a valid encoding).
        let last = hello.len() - 1;
        hello[last] ^= 1;
        let (resp, server_hello) = Responder::respond(&hello, b"pw", &binding()).unwrap();
        assert!(init.finish(&server_hello).is_err());
        assert!(resp.finish(&[0u8; CLIENT_FINISH_LEN]).is_err());
    }

    #[test]
    fn rejects_wrong_magic_and_sizes() {
        let init = Initiator::start(b"pw", binding()).unwrap();
        let mut hello = init.client_hello().to_vec();
        hello[4] = 2;
        assert!(Responder::respond(&hello, b"pw", &binding()).is_err());
        assert!(Responder::respond(&hello[..100], b"pw", &binding()).is_err());
        assert!(init.finish(&[0u8; 10]).is_err());
    }

    #[test]
    fn rejects_identity_point() {
        // An all-zero ristretto encoding is the identity element; accepting it
        // would make the shared secret independent of the password.
        let init = Initiator::start(b"pw", binding()).unwrap();
        let mut hello = init.client_hello().to_vec();
        hello[MAGIC.len() + 16..MAGIC.len() + 48].fill(0);
        assert!(Responder::respond(&hello, b"pw", &binding()).is_err());
    }
}
