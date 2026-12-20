use super::{VerifiedAccountLookup, verify_current_account_lookup as verify};
use commonware_codec::Encode;
use js_sys::{BigInt, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

/// Authenticate one fixed account update, returning `{location, key, value}` and throwing on
/// failure.
#[wasm_bindgen]
pub fn verify_current_account_lookup(
    proof: &[u8],
    root: &[u8],
    key: &[u8],
    expected_tip: u64,
    encoded_operation: &[u8],
) -> Result<JsValue, JsValue> {
    let VerifiedAccountLookup {
        location,
        key,
        account,
    } = verify(proof, root, key, expected_tip, encoded_operation)
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    let result = Object::new();
    Reflect::set(&result, &"location".into(), &BigInt::from(location).into())?;
    Reflect::set(
        &result,
        &"key".into(),
        &Uint8Array::from(key.as_ref()).into(),
    )?;
    Reflect::set(
        &result,
        &"value".into(),
        &Uint8Array::from(account.encode().as_ref()).into(),
    )?;
    Ok(result.into())
}

use super::finality;
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::{Hasher, blake3::Digest};
use commonware_cryptography_blake3::Blake3;
use constantinople_primitives::{AccountKey, Wallet, epoch::Checkpoint};

fn invalid(message: &str) -> JsValue {
    js_sys::Error::new(message).into()
}

#[wasm_bindgen]
pub fn blake3(bytes: &[u8]) -> Vec<u8> {
    Blake3::hash(&[bytes]).0.to_vec()
}

#[wasm_bindgen]
pub fn certificate_epoch(bytes: &[u8]) -> Result<u64, JsValue> {
    finality::certificate_epoch(bytes).ok_or_else(|| invalid("invalid certificate round"))
}

#[wasm_bindgen]
pub fn checkpoint_epoch(bytes: &[u8]) -> Result<u64, JsValue> {
    Checkpoint::decode(Copying(bytes))
        .map(|cp| cp.epoch)
        .map_err(|_| invalid("invalid epoch checkpoint"))
}

#[wasm_bindgen]
pub fn verify_finalization(checkpoint: &[u8], bytes: &[u8]) -> Result<JsValue, JsValue> {
    finalization(finality::Domain::Consensus, checkpoint, bytes)
}

/// Opt-in for coded MAC deployments. Use it for every epoch of such a deployment.
#[wasm_bindgen]
pub fn verify_coded_mac_finalization(checkpoint: &[u8], bytes: &[u8]) -> Result<JsValue, JsValue> {
    finalization(finality::Domain::CodedMacs, checkpoint, bytes)
}

fn finalization(
    domain: finality::Domain,
    checkpoint: &[u8],
    bytes: &[u8],
) -> Result<JsValue, JsValue> {
    let trust =
        Checkpoint::decode(Copying(checkpoint)).map_err(|_| invalid("invalid epoch checkpoint"))?;
    let verified = finality::verify_finalization_in(domain, trust, bytes)
        .ok_or_else(|| invalid("invalid finalization or certified header"))?;
    let result = header_object(&verified.header)?;
    Reflect::set(
        &result,
        &"view".into(),
        &BigInt::from(verified.round.view().get()).into(),
    )?;
    Reflect::set(
        &result,
        &"blockDigest".into(),
        &Uint8Array::from(verified.digest.as_ref()).into(),
    )?;
    Ok(result.into())
}

#[wasm_bindgen]
pub fn authenticated_header(bytes: &[u8], digest: &[u8]) -> Result<JsValue, JsValue> {
    let digest = Digest::decode(Copying(digest)).map_err(|_| invalid("invalid header digest"))?;
    let header = finality::authenticated_header(bytes, &digest)
        .ok_or_else(|| invalid("block header does not match its certified digest or epoch"))?;
    Ok(header_object(&header)?.into())
}

fn header_object(header: &finality::ExecutionHeader) -> Result<Object, JsValue> {
    let result = Object::new();
    for (name, value) in [
        ("epoch", header.context.round.epoch().get()),
        ("contextView", header.context.round.view().get()),
        ("view", header.context.round.view().get()),
        ("height", header.height),
        ("timestampMs", header.timestamp),
        ("stateStart", header.state_range.start()),
        ("stateTip", header.state_range.end()),
        ("transactionsStart", header.transactions_range.start()),
        ("transactionsTip", header.transactions_range.end()),
    ] {
        Reflect::set(&result, &name.into(), &BigInt::from(value).into())?;
    }
    for (name, digest) in [
        ("parentDigest", header.parent),
        ("stateRoot", header.state_root),
        ("transactionsRoot", header.transactions_root),
    ] {
        Reflect::set(
            &result,
            &name.into(),
            &Uint8Array::from(digest.as_ref()).into(),
        )?;
    }
    if let Some(next) = header.next_epoch {
        Reflect::set(
            &result,
            &"nextEpoch".into(),
            &Uint8Array::from(next.encode().as_ref()).into(),
        )?;
    }
    Ok(result)
}

#[wasm_bindgen]
pub fn verify_transaction(bytes: &[u8]) -> Result<JsValue, JsValue> {
    let tx = finality::verify_transaction(bytes)
        .ok_or_else(|| invalid("invalid transaction signature or wallet proof"))?;
    let value = tx.value();
    let sender = value.sender().ok_or_else(|| invalid("invalid sender"))?;
    let recipient = value.recipient();

    // Use the same decoder for draft checks, history and proof verification.
    let result = Object::new();
    for (name, bytes) in [
        ("digest", tx.message_digest().as_ref()),
        ("senderPublicKey", sender.as_ref()),
        ("recipient", recipient.as_ref()),
    ] {
        Reflect::set(&result, &name.into(), &Uint8Array::from(bytes).into())?;
    }
    for (name, number) in [
        ("value", value.value),
        ("generation", value.key.generation),
        ("position", value.key.position),
    ] {
        Reflect::set(&result, &name.into(), &BigInt::from(number).into())?;
    }
    Ok(result.into())
}

/// The database commits each slot reservation before calling `sign`.
#[wasm_bindgen]
pub struct SigningWallet(Wallet);

#[wasm_bindgen]
impl SigningWallet {
    #[wasm_bindgen(constructor)]
    pub fn new(seed: &[u8], generation: u64) -> Result<Self, JsValue> {
        let seed = seed
            .try_into()
            .map_err(|_| invalid("invalid wallet seed"))?;
        Ok(Self(Wallet::restore(seed, generation)))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    pub fn label(&self) -> Vec<u8> {
        self.0.label().to_vec()
    }

    pub fn recovery_key(&self) -> Vec<u8> {
        self.0.recovery_key().to_vec()
    }

    pub fn commitment(&self, position: u64) -> Result<Vec<u8>, JsValue> {
        self.0
            .commitment(position)
            .map(|key| key.to_vec())
            .ok_or_else(|| invalid("invalid slot position"))
    }

    pub fn sign(&self, position: u64, recipient: &[u8], amount: u64) -> Result<Vec<u8>, JsValue> {
        let recipient =
            AccountKey::decode(Copying(recipient)).map_err(|_| invalid("invalid recipient"))?;
        let amount = core::num::NonZeroU64::new(amount).ok_or_else(|| invalid("empty payment"))?;
        self.0
            .sign_reserved(position, recipient, amount)
            .map(|tx| tx.encode().to_vec())
            .ok_or_else(|| invalid("wallet signing position is spent or unavailable"))
    }

    pub fn reset(&self) -> Result<Vec<u8>, JsValue> {
        self.0
            .reset()
            .map(|tx| tx.encode().to_vec())
            .ok_or_else(|| invalid("invalid wallet reset"))
    }
}
