// SPDX-License-Identifier: BSD-3-Clause
//
//! HF4 claim record wire codecs.
//!
//! These codecs cover only the stored v1 and v2 record formats pinned by the
//! HF4 Go reference vectors. They do not verify a claim proof, authorize a
//! source snapshot, or issue/settle funds.

use std::fmt;

const RECORD_V1: u8 = 1;
const RECORD_V2: u8 = 2;
const SOURCE_ANCHOR_LEN: usize = 32;
const RELEASE_STATE_LEN: usize = 3 * 8;

/// A strictly decoded HF4 claim record v1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HF4ClaimRecordV1 {
    pub source_anchor: [u8; SOURCE_ANCHOR_LEN],
    pub policy_version: u32,
    pub amount: u64,
    pub destination: Vec<u8>,
    pub commitment: Vec<u8>,
}

impl HF4ClaimRecordV1 {
    /// Encode the canonical v1 record layout used by the pinned Go vectors.
    pub fn encode(&self) -> Result<Vec<u8>, RecordCodecError> {
        encode_record_fields(RECORD_V1, self)
    }

    /// Decode a canonical v1 record. Unknown versions, truncation, invalid
    /// mandatory fields, and trailing bytes are rejected.
    pub fn decode(input: &[u8]) -> Result<Self, RecordCodecError> {
        decode_record_fields(input, RECORD_V1)
    }
}

/// A strictly decoded HF4 claim record v2 with release accounting state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HF4ClaimRecordV2 {
    pub record: HF4ClaimRecordV1,
    pub entitlement: u64,
    pub released_total: u64,
    pub last_release_epoch: u64,
}

impl HF4ClaimRecordV2 {
    /// Encode a canonical v2 record after checking its release invariants.
    pub fn encode(&self) -> Result<Vec<u8>, RecordCodecError> {
        validate_v2(self)?;
        let mut out = encode_record_fields(RECORD_V2, &self.record)?;
        out.try_reserve_exact(RELEASE_STATE_LEN)
            .map_err(|_| RecordCodecError::AllocationFailure("v2 release state"))?;
        out.extend_from_slice(&self.entitlement.to_be_bytes());
        out.extend_from_slice(&self.released_total.to_be_bytes());
        out.extend_from_slice(&self.last_release_epoch.to_be_bytes());
        Ok(out)
    }

    /// Decode a canonical v2 record, refusing v1 records and invalid release
    /// state rather than interpreting them as a zeroed v2 record.
    pub fn decode(input: &[u8]) -> Result<Self, RecordCodecError> {
        if input.len() < 1 + RELEASE_STATE_LEN {
            return Err(RecordCodecError::Truncated("v2 release state"));
        }
        let body_end = input.len() - RELEASE_STATE_LEN;
        let record = decode_record_fields(&input[..body_end], RECORD_V2)?;
        let release = &input[body_end..];
        let decoded = Self {
            record,
            entitlement: read_u64(&release[0..8]),
            released_total: read_u64(&release[8..16]),
            last_release_epoch: read_u64(&release[16..24]),
        };
        validate_v2(&decoded)?;
        Ok(decoded)
    }
}

/// Errors returned by the strict HF4 claim record codecs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordCodecError {
    Empty,
    UnsupportedVersion {
        expected: u8,
        actual: u8,
    },
    Truncated(&'static str),
    EmptyDestination,
    EmptyCommitment,
    ZeroCommitment,
    TrailingBytes,
    LengthOverflow(&'static str),
    AllocationFailure(&'static str),
    ZeroEntitlement,
    EntitlementDoesNotMatchAmount {
        entitlement: u64,
        amount: u64,
    },
    ReleasedTotalExceedsEntitlement {
        released_total: u64,
        entitlement: u64,
    },
}

impl fmt::Display for RecordCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty record"),
            Self::UnsupportedVersion { expected, actual } => {
                write!(f, "expected record version {expected}, got {actual}")
            }
            Self::Truncated(field) => write!(f, "truncated {field}"),
            Self::EmptyDestination => f.write_str("empty destination"),
            Self::EmptyCommitment => f.write_str("empty commitment"),
            Self::ZeroCommitment => f.write_str("zero commitment"),
            Self::TrailingBytes => f.write_str("trailing bytes"),
            Self::LengthOverflow(field) => write!(f, "{field} length does not fit u32"),
            Self::AllocationFailure(field) => write!(f, "cannot allocate {field}"),
            Self::ZeroEntitlement => f.write_str("zero entitlement"),
            Self::EntitlementDoesNotMatchAmount {
                entitlement,
                amount,
            } => write!(
                f,
                "entitlement {entitlement} does not match credited amount {amount}"
            ),
            Self::ReleasedTotalExceedsEntitlement {
                released_total,
                entitlement,
            } => write!(
                f,
                "released total {released_total} exceeds entitlement {entitlement}"
            ),
        }
    }
}

impl std::error::Error for RecordCodecError {}

fn encode_record_fields(
    version: u8,
    record: &HF4ClaimRecordV1,
) -> Result<Vec<u8>, RecordCodecError> {
    validate_record(record)?;
    let destination_len = u32::try_from(record.destination.len())
        .map_err(|_| RecordCodecError::LengthOverflow("destination"))?;
    let commitment_len = u32::try_from(record.commitment.len())
        .map_err(|_| RecordCodecError::LengthOverflow("commitment"))?;

    let capacity = 1usize
        .checked_add(SOURCE_ANCHOR_LEN + 4 + 8 + 4 + 4)
        .and_then(|n| n.checked_add(record.destination.len()))
        .and_then(|n| n.checked_add(record.commitment.len()))
        .ok_or(RecordCodecError::LengthOverflow("record"))?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| RecordCodecError::AllocationFailure("record encoding"))?;
    out.push(version);
    out.extend_from_slice(&record.source_anchor);
    out.extend_from_slice(&record.policy_version.to_be_bytes());
    out.extend_from_slice(&record.amount.to_be_bytes());
    out.extend_from_slice(&destination_len.to_be_bytes());
    out.extend_from_slice(&record.destination);
    out.extend_from_slice(&commitment_len.to_be_bytes());
    out.extend_from_slice(&record.commitment);
    Ok(out)
}

fn decode_record_fields(
    input: &[u8],
    expected_version: u8,
) -> Result<HF4ClaimRecordV1, RecordCodecError> {
    if input.is_empty() {
        return Err(RecordCodecError::Empty);
    }
    if input[0] != expected_version {
        return Err(RecordCodecError::UnsupportedVersion {
            expected: expected_version,
            actual: input[0],
        });
    }

    let mut cursor = Cursor::new(&input[1..]);
    let source_anchor = cursor
        .take(SOURCE_ANCHOR_LEN, "source anchor")?
        .try_into()
        .unwrap();
    let policy_version = u32::from_be_bytes(cursor.take(4, "policy version")?.try_into().unwrap());
    let amount = u64::from_be_bytes(cursor.take(8, "amount")?.try_into().unwrap());
    let destination = copy_bytes(cursor.length_prefixed("destination")?, "destination")?;
    if destination.is_empty() {
        return Err(RecordCodecError::EmptyDestination);
    }
    let commitment = copy_bytes(cursor.length_prefixed("commitment")?, "commitment")?;
    if commitment.is_empty() {
        return Err(RecordCodecError::EmptyCommitment);
    }
    if !cursor.is_empty() {
        return Err(RecordCodecError::TrailingBytes);
    }

    let record = HF4ClaimRecordV1 {
        source_anchor,
        policy_version,
        amount,
        destination,
        commitment,
    };
    validate_record(&record)?;
    Ok(record)
}

fn validate_record(record: &HF4ClaimRecordV1) -> Result<(), RecordCodecError> {
    if record.destination.is_empty() {
        return Err(RecordCodecError::EmptyDestination);
    }
    if record.commitment.is_empty() {
        return Err(RecordCodecError::EmptyCommitment);
    }
    if record.commitment.iter().all(|byte| *byte == 0) {
        return Err(RecordCodecError::ZeroCommitment);
    }
    Ok(())
}

fn copy_bytes(bytes: &[u8], field: &'static str) -> Result<Vec<u8>, RecordCodecError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len())
        .map_err(|_| RecordCodecError::AllocationFailure(field))?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

fn validate_v2(record: &HF4ClaimRecordV2) -> Result<(), RecordCodecError> {
    validate_record(&record.record)?;
    if record.entitlement == 0 {
        return Err(RecordCodecError::ZeroEntitlement);
    }
    if record.entitlement != record.record.amount {
        return Err(RecordCodecError::EntitlementDoesNotMatchAmount {
            entitlement: record.entitlement,
            amount: record.record.amount,
        });
    }
    if record.released_total > record.entitlement {
        return Err(RecordCodecError::ReleasedTotalExceedsEntitlement {
            released_total: record.released_total,
            entitlement: record.entitlement,
        });
    }
    Ok(())
}

struct Cursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn take(&mut self, count: usize, field: &'static str) -> Result<&'a [u8], RecordCodecError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(RecordCodecError::Truncated(field))?;
        let bytes = self
            .input
            .get(self.position..end)
            .ok_or(RecordCodecError::Truncated(field))?;
        self.position = end;
        Ok(bytes)
    }

    fn length_prefixed(&mut self, field: &'static str) -> Result<&'a [u8], RecordCodecError> {
        let encoded_len = u32::from_be_bytes(self.take(4, "field length")?.try_into().unwrap());
        let len = usize::try_from(encoded_len).map_err(|_| RecordCodecError::Truncated(field))?;
        self.take(len, field)
    }

    fn is_empty(&self) -> bool {
        self.position == self.input.len()
    }
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const GO_VECTORS: &str = include_str!("../tests/data/hf4-parity-vectors.json");

    fn vector(name: &str) -> (Vec<u8>, usize) {
        let fixture: Value = serde_json::from_str(GO_VECTORS).unwrap();
        let entry = fixture["accepted"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("missing Go vector {name}"));
        let encoded = hex::decode(entry["encoding_hex"].as_str().unwrap()).unwrap();
        let length = entry["length"].as_u64().unwrap() as usize;
        (encoded, length)
    }

    fn sample_v1() -> HF4ClaimRecordV1 {
        HF4ClaimRecordV1::decode(&vector("claim_record_v1").0).unwrap()
    }

    fn sample_v2() -> HF4ClaimRecordV2 {
        HF4ClaimRecordV2::decode(&vector("claim_record_v2").0).unwrap()
    }

    #[test]
    fn record_codecs_match_pinned_go_bytes_and_round_trip() {
        let (v1_bytes, v1_len) = vector("claim_record_v1");
        assert_eq!(v1_bytes.len(), v1_len);
        let v1 = HF4ClaimRecordV1::decode(&v1_bytes).unwrap();
        assert_eq!(v1.encode().unwrap(), v1_bytes);

        let (v2_bytes, v2_len) = vector("claim_record_v2");
        assert_eq!(v2_bytes.len(), v2_len);
        let v2 = HF4ClaimRecordV2::decode(&v2_bytes).unwrap();
        assert_eq!(v2.encode().unwrap(), v2_bytes);
        assert_eq!(v2.record, v1);
    }

    #[test]
    fn b2_rounding_vector_pins_the_unresolved_schedule_choice() {
        // This mirrors the Go reference policy path: floor(source * B / E),
        // then floor(integer_entitlement * epoch / N). The Freebuff draft's
        // combined floor is a distinct candidate. Keep both visible without
        // treating either formula as the approved consensus specification.
        // The Go test exercises its policy/release functions; these copied
        // values make the same small vector visible on the Rust side.
        let (budget, eligible_total, source_amount, epochs) = (19u64, 20u64, 2u64, 4u64);
        let entitlement =
            (u128::from(source_amount) * u128::from(budget) / u128::from(eligible_total)) as u64;
        assert_eq!(entitlement, 1);

        let epoch = 3u64;
        let go_two_stage =
            (u128::from(entitlement) * u128::from(epoch) / u128::from(epochs)) as u64;
        let combined_floor = (u128::from(budget) * u128::from(source_amount) * u128::from(epoch)
            / (u128::from(eligible_total) * u128::from(epochs)))
            as u64;
        assert_eq!(go_two_stage, 0);
        assert_eq!(combined_floor, 1);

        let go_final = (u128::from(entitlement) * u128::from(epochs) / u128::from(epochs)) as u64;
        let combined_final = (u128::from(budget) * u128::from(source_amount) * u128::from(epochs)
            / (u128::from(eligible_total) * u128::from(epochs)))
            as u64;
        assert_eq!((go_final, combined_final), (1, 1));
    }

    #[test]
    fn decoders_refuse_cross_version_truncation_and_trailing_bytes() {
        let (v1, _) = vector("claim_record_v1");
        let (v2, _) = vector("claim_record_v2");
        assert!(HF4ClaimRecordV1::decode(&v2).is_err());
        assert!(HF4ClaimRecordV2::decode(&v1).is_err());

        let mut truncated_v1 = v1.clone();
        truncated_v1.pop();
        assert!(HF4ClaimRecordV1::decode(&truncated_v1).is_err());
        let mut truncated_v2 = v2.clone();
        truncated_v2.pop();
        assert!(HF4ClaimRecordV2::decode(&truncated_v2).is_err());

        let mut trailing_v1 = v1;
        trailing_v1.push(0);
        assert_eq!(
            HF4ClaimRecordV1::decode(&trailing_v1),
            Err(RecordCodecError::TrailingBytes)
        );

        let mut trailing_v2 = v2;
        trailing_v2.insert(trailing_v2.len() - RELEASE_STATE_LEN, 0);
        assert_eq!(
            HF4ClaimRecordV2::decode(&trailing_v2),
            Err(RecordCodecError::TrailingBytes)
        );
    }

    #[test]
    fn v1_codec_rejects_invalid_required_fields() {
        let mut empty_destination = vector("claim_record_v1").0;
        empty_destination[45..49].fill(0);
        assert_eq!(
            HF4ClaimRecordV1::decode(&empty_destination),
            Err(RecordCodecError::EmptyDestination)
        );

        let mut empty_commitment = vector("claim_record_v1").0;
        empty_commitment[52..56].fill(0);
        assert_eq!(
            HF4ClaimRecordV1::decode(&empty_commitment),
            Err(RecordCodecError::EmptyCommitment)
        );

        let mut zero_commitment = vector("claim_record_v1").0;
        zero_commitment[56..].fill(0);
        assert_eq!(
            HF4ClaimRecordV1::decode(&zero_commitment),
            Err(RecordCodecError::ZeroCommitment)
        );

        let mut unknown_version = vector("claim_record_v1").0;
        unknown_version[0] = 3;
        assert!(matches!(
            HF4ClaimRecordV1::decode(&unknown_version),
            Err(RecordCodecError::UnsupportedVersion { actual: 3, .. })
        ));
    }

    #[test]
    fn v2_codec_enforces_release_invariants_on_encode_and_decode() {
        let mut zero_entitlement = sample_v2();
        zero_entitlement.entitlement = 0;
        assert_eq!(
            zero_entitlement.encode(),
            Err(RecordCodecError::ZeroEntitlement)
        );

        let mut mismatched_entitlement = sample_v2();
        mismatched_entitlement.entitlement -= 1;
        assert!(matches!(
            mismatched_entitlement.encode(),
            Err(RecordCodecError::EntitlementDoesNotMatchAmount { .. })
        ));

        let mut released_past_entitlement = sample_v2();
        released_past_entitlement.released_total = released_past_entitlement.entitlement + 1;
        assert!(matches!(
            released_past_entitlement.encode(),
            Err(RecordCodecError::ReleasedTotalExceedsEntitlement { .. })
        ));

        let mut invalid_wire = vector("claim_record_v2").0;
        let release_offset = invalid_wire.len() - RELEASE_STATE_LEN;
        invalid_wire[release_offset..release_offset + 8].fill(0);
        assert_eq!(
            HF4ClaimRecordV2::decode(&invalid_wire),
            Err(RecordCodecError::ZeroEntitlement)
        );
    }

    #[test]
    fn v1_encoder_rejects_empty_or_zero_required_fields() {
        let mut record = sample_v1();
        record.destination.clear();
        assert_eq!(record.encode(), Err(RecordCodecError::EmptyDestination));

        let mut record = sample_v1();
        record.commitment.clear();
        assert_eq!(record.encode(), Err(RecordCodecError::EmptyCommitment));

        let mut record = sample_v1();
        record.commitment.fill(0);
        assert_eq!(record.encode(), Err(RecordCodecError::ZeroCommitment));
    }

    #[test]
    fn decoders_reject_attacker_sized_prefixes_without_allocating_them() {
        let mut destination_len = vector("claim_record_v1").0;
        destination_len[45..49].fill(0xff);
        assert_eq!(
            HF4ClaimRecordV1::decode(&destination_len),
            Err(RecordCodecError::Truncated("destination"))
        );

        let mut commitment_len = vector("claim_record_v1").0;
        commitment_len[52..56].fill(0xff);
        assert_eq!(
            HF4ClaimRecordV1::decode(&commitment_len),
            Err(RecordCodecError::Truncated("commitment"))
        );
    }
}
