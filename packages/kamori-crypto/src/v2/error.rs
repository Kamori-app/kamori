//! The error codes of the v2 layer. Each negative vector names one of them by
//! its snake_case string; "any error" never counts.

use std::fmt;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The runner got bytes that are not a well-formed vector file.
    VectorFileMalformed,
    /// A vector file named after an account code file this build leaves out; its
    /// cases are not read. The web engine module carries only the files whose code
    /// it ships (document 1, «Кто запускает»).
    VectorFileNotInModule,
    /// A suite or algorithm number that this build does not know.
    UnsupportedSuite,
    /// A signature container of a wrong length or an unknown number.
    SignatureMalformed,
    /// A signature algorithm below the purpose's minimum.
    SignatureAlgorithmTooWeak,
    /// A signature that does not verify; the error does not say which half.
    SignatureInvalid,
    /// A public key of a wrong length or number, or a half that does not decode.
    PublicKeyInvalid,
    /// The input ends before a field does.
    EncodingTruncated,
    /// Bytes remain after the last field.
    EncodingTrailingBytes,
    /// A form the rules refuse: an unsorted or repeated list, the nil UUID, a counter of 0, an optional byte other than 0x00 or 0x01, or a re-encoding that differs.
    EncodingNonCanonical,
    /// An enumeration value or version this build does not know.
    EncodingUnknownEnum,
    /// A length or count over the field's limit, or a signed body over 256 KiB.
    EncodingLengthExceeded,
    /// An extension block that does not parse: tag 0, tags out of order or repeated, a length past the block, or a value of a known tag that is not well-formed.
    TlvMalformed,
    /// An unknown tag from 0x8000 up.
    TlvUnknownCritical,
    /// A signed service_scope other than the build's.
    ServiceScopeMismatch,
    /// A transport field differs from the signed one it repeats.
    OuterFieldMismatch,
    /// A certificate of a known device_id with another signing key.
    DeviceKeyChanged,
    /// A successor certificate whose generation is not above the previous one,
    /// or whose KEM generation is below it.
    GenerationNotIncreasing,
    /// A structure that names another account identity or generation than the one it is checked against.
    IdentityMismatch,
    /// A key package of the wrong length, version or form.
    KeyPackageMalformed,
    /// A key package that does not open for this context and key.
    KeyPackageOpenFailed,
    /// A key package whose hash is not in the signed set.
    KeyPackageNotInSet,
    /// A package hash list whose hash is not the signed one.
    PackageSetHashMismatch,
    /// Key packages that are not one for each recipient, or that come without the
    /// one manifest that opens their epoch.
    KeyPackageRecipientMismatch,
    /// An epoch key that does not match its signed commitment.
    EpochKeyCommitmentMismatch,
    /// A pre-shared key that is not 32 bytes, or an empty psk_id.
    PskInvalid,
    /// An HPKE encapsulated key that is not 1 120 bytes or does not decode.
    HpkeMalformed,
    /// An HPKE ciphertext that does not open for this key, info, mode and psk.
    HpkeOpenFailed,
    /// A wrapped master key of the wrong length or version.
    MasterKeyWrapMalformed,
    /// A wrapped master key that does not open for this export key and context.
    MasterKeyWrapOpenFailed,
    /// An account identity whose keys are not those of the master key.
    IdentityKeyMismatch,
    /// An OPAQUE export key shorter than 32 bytes.
    ExportKeyTooShort,
    /// Pasted text without an invite link of 43 base64url characters after `#invite-v2=` (document 1, «Ссылка и QR»).
    InviteLinkMalformed,
    /// An invite code that is not 24 words of the list.
    InviteCodeMalformed,
    /// An invite code whose checksum fits neither kind: a typo.
    InviteCodeChecksum,
    /// An invite code whose checksum is a recovery kit's.
    InviteCodeIsRecoveryKit,
    /// A recovery kit that is not 24 words of the list.
    RecoveryKitMalformed,
    /// A recovery kit whose checksum fits neither kind: a typo.
    RecoveryKitChecksum,
    /// A recovery kit whose checksum is an invite code's.
    RecoveryKitIsInviteCode,
    /// A password the OpaqueString profile forbids.
    PasswordInvalid,
    /// A new password shorter than 15 characters.
    PasswordTooShort,
    /// A password longer than 1 024 bytes.
    PasswordTooLong,
    /// A new password that contains the user name.
    PasswordContainsUsername,
    /// A new password that contains the name of the service.
    PasswordContainsServiceName,
    /// A new password on the list of common passwords.
    PasswordTooCommon,
    /// An entry whose position or `prev_entry_hash` does not follow its chain's
    /// head, or an entry of another space or generation.
    LogChainMismatch,
    /// Two different entries at one position of one chain.
    LogFork,
    /// A reference to an entry, manifest, checkpoint or certificate that is not known.
    LogReferenceUnknown,
    /// A chain referring to an earlier position than it referred to before.
    LogReferenceRegressed,
    /// A (`device_id`, `op_id`) pair already used in this generation.
    LogOpIdConflict,
    /// An author without the right to write this entry.
    LogAuthorNotPermitted,
    /// An entry above the closure of its chain segment.
    LogAfterCut,
    /// A control kind whose format is not defined yet.
    LogControlKindUnknown,
    /// A content kind or checkpoint mode the server does not accept yet.
    LogKindNotAccepted,
    /// A `manifest_hash` that is not the current manifest.
    ManifestStale,
    /// A manifest change its signer may not make.
    ManifestChangeNotPermitted,
    /// Two manifests with the same predecessor.
    ManifestFork,
    /// A member's manifest over the hourly rate.
    ManifestRateLimited,
    /// A closure below the chain's current head.
    CutStale,
    /// A closure below what the history already covers.
    CutBelowHistory,
    /// A checkpoint whose frontier goes back on a chain.
    CheckpointRegressed,
    /// A checkpoint whose frontier or state differs from the computed one.
    CheckpointMismatch,
    /// A checkpoint set that is not causally closed.
    CheckpointNotClosed,
    /// A checkpoint state over 16 MiB.
    CheckpointStateTooLarge,
    /// Two checkpoints with the same predecessor.
    CheckpointFork,
    /// A write after which the next checkpoint state would exceed its limit.
    SpaceStateFull,
    /// A fork closure whose proof does not hold.
    ForkProofInvalid,
    /// An entry of a generation whose close the server took: the client goes
    /// on in the next generation instead of mending its chain.
    GenerationClosed,
    /// Reserved: no verdict carries it since the owner's decision of
    /// 2026-12-21 (the limit of candidates bounds the pins, not the
    /// verdicts). The name stays the write gate's (`WriteGate::PinsFull`)
    /// and the code keeps its value.
    PinsFull,
    /// More recipients than the key packages of one rotation.
    SpaceRecipientLimit,
    /// A new stream in a space that holds `SPACE_STREAM_MAX` of them.
    SpaceStreamLimit,
    /// A successor certificate whose KEM generation does not follow.
    KemGenerationMismatch,
    /// An epoch without its rotation commitment.
    RotationCommitmentMissing,
    /// A rotation commitment that does not fit its manifest or packages.
    RotationCommitmentMismatch,
    /// A second rotation commitment of one manifest.
    RotationCommitmentFork,
    /// A package grant that does not fit its manifest, epoch or recipients.
    PackageGrantMismatch,
    /// An invite in an own store, where it gives nothing.
    InviteGrantVoid,
    /// An invite past its term, or a term outside the bounds.
    InviteExpired,
    /// A revoked invite.
    InviteRevoked,
    /// An invite another claim holds.
    InviteAlreadyClaimed,
    /// A claim that waited too long to be admitted.
    InviteClaimExpired,
    /// An invite payload of a wrong length or version.
    InvitePayloadMalformed,
    /// An invite payload that does not open.
    InvitePayloadOpenFailed,
}

impl ErrorCode {
    pub const ALL: &[ErrorCode] = &[
        ErrorCode::VectorFileMalformed,
        ErrorCode::VectorFileNotInModule,
        ErrorCode::UnsupportedSuite,
        ErrorCode::SignatureMalformed,
        ErrorCode::SignatureAlgorithmTooWeak,
        ErrorCode::SignatureInvalid,
        ErrorCode::PublicKeyInvalid,
        ErrorCode::EncodingTruncated,
        ErrorCode::EncodingTrailingBytes,
        ErrorCode::EncodingNonCanonical,
        ErrorCode::EncodingUnknownEnum,
        ErrorCode::EncodingLengthExceeded,
        ErrorCode::TlvMalformed,
        ErrorCode::TlvUnknownCritical,
        ErrorCode::ServiceScopeMismatch,
        ErrorCode::OuterFieldMismatch,
        ErrorCode::DeviceKeyChanged,
        ErrorCode::GenerationNotIncreasing,
        ErrorCode::IdentityMismatch,
        ErrorCode::KeyPackageMalformed,
        ErrorCode::KeyPackageOpenFailed,
        ErrorCode::KeyPackageNotInSet,
        ErrorCode::PackageSetHashMismatch,
        ErrorCode::KeyPackageRecipientMismatch,
        ErrorCode::EpochKeyCommitmentMismatch,
        ErrorCode::PskInvalid,
        ErrorCode::HpkeMalformed,
        ErrorCode::HpkeOpenFailed,
        ErrorCode::MasterKeyWrapMalformed,
        ErrorCode::MasterKeyWrapOpenFailed,
        ErrorCode::IdentityKeyMismatch,
        ErrorCode::ExportKeyTooShort,
        ErrorCode::InviteLinkMalformed,
        ErrorCode::InviteCodeMalformed,
        ErrorCode::InviteCodeChecksum,
        ErrorCode::InviteCodeIsRecoveryKit,
        ErrorCode::RecoveryKitMalformed,
        ErrorCode::RecoveryKitChecksum,
        ErrorCode::RecoveryKitIsInviteCode,
        ErrorCode::PasswordInvalid,
        ErrorCode::PasswordTooShort,
        ErrorCode::PasswordTooLong,
        ErrorCode::PasswordContainsUsername,
        ErrorCode::PasswordContainsServiceName,
        ErrorCode::PasswordTooCommon,
        ErrorCode::LogChainMismatch,
        ErrorCode::LogFork,
        ErrorCode::LogReferenceUnknown,
        ErrorCode::LogReferenceRegressed,
        ErrorCode::LogOpIdConflict,
        ErrorCode::LogAuthorNotPermitted,
        ErrorCode::LogAfterCut,
        ErrorCode::LogControlKindUnknown,
        ErrorCode::LogKindNotAccepted,
        ErrorCode::ManifestStale,
        ErrorCode::ManifestChangeNotPermitted,
        ErrorCode::ManifestFork,
        ErrorCode::ManifestRateLimited,
        ErrorCode::CutStale,
        ErrorCode::CutBelowHistory,
        ErrorCode::CheckpointRegressed,
        ErrorCode::CheckpointMismatch,
        ErrorCode::CheckpointNotClosed,
        ErrorCode::CheckpointStateTooLarge,
        ErrorCode::CheckpointFork,
        ErrorCode::SpaceStateFull,
        ErrorCode::ForkProofInvalid,
        ErrorCode::GenerationClosed,
        ErrorCode::PinsFull,
        ErrorCode::SpaceRecipientLimit,
        ErrorCode::SpaceStreamLimit,
        ErrorCode::KemGenerationMismatch,
        ErrorCode::RotationCommitmentMissing,
        ErrorCode::RotationCommitmentMismatch,
        ErrorCode::RotationCommitmentFork,
        ErrorCode::PackageGrantMismatch,
        ErrorCode::InviteGrantVoid,
        ErrorCode::InviteExpired,
        ErrorCode::InviteRevoked,
        ErrorCode::InviteAlreadyClaimed,
        ErrorCode::InviteClaimExpired,
        ErrorCode::InvitePayloadMalformed,
        ErrorCode::InvitePayloadOpenFailed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::VectorFileMalformed => "vector_file_malformed",
            ErrorCode::VectorFileNotInModule => "vector_file_not_in_module",
            ErrorCode::UnsupportedSuite => "unsupported_suite",
            ErrorCode::SignatureMalformed => "signature_malformed",
            ErrorCode::SignatureAlgorithmTooWeak => "signature_algorithm_too_weak",
            ErrorCode::SignatureInvalid => "signature_invalid",
            ErrorCode::PublicKeyInvalid => "public_key_invalid",
            ErrorCode::EncodingTruncated => "encoding_truncated",
            ErrorCode::EncodingTrailingBytes => "encoding_trailing_bytes",
            ErrorCode::EncodingNonCanonical => "encoding_non_canonical",
            ErrorCode::EncodingUnknownEnum => "encoding_unknown_enum",
            ErrorCode::EncodingLengthExceeded => "encoding_length_exceeded",
            ErrorCode::TlvMalformed => "tlv_malformed",
            ErrorCode::TlvUnknownCritical => "tlv_unknown_critical",
            ErrorCode::ServiceScopeMismatch => "service_scope_mismatch",
            ErrorCode::OuterFieldMismatch => "outer_field_mismatch",
            ErrorCode::DeviceKeyChanged => "device_key_changed",
            ErrorCode::GenerationNotIncreasing => "generation_not_increasing",
            ErrorCode::IdentityMismatch => "identity_mismatch",
            ErrorCode::KeyPackageMalformed => "key_package_malformed",
            ErrorCode::KeyPackageOpenFailed => "key_package_open_failed",
            ErrorCode::KeyPackageNotInSet => "key_package_not_in_set",
            ErrorCode::PackageSetHashMismatch => "package_set_hash_mismatch",
            ErrorCode::KeyPackageRecipientMismatch => "key_package_recipient_mismatch",
            ErrorCode::EpochKeyCommitmentMismatch => "epoch_key_commitment_mismatch",
            ErrorCode::PskInvalid => "psk_invalid",
            ErrorCode::HpkeMalformed => "hpke_malformed",
            ErrorCode::HpkeOpenFailed => "hpke_open_failed",
            ErrorCode::MasterKeyWrapMalformed => "master_key_wrap_malformed",
            ErrorCode::MasterKeyWrapOpenFailed => "master_key_wrap_open_failed",
            ErrorCode::IdentityKeyMismatch => "identity_key_mismatch",
            ErrorCode::ExportKeyTooShort => "export_key_too_short",
            ErrorCode::InviteLinkMalformed => "invite_link_malformed",
            ErrorCode::InviteCodeMalformed => "invite_code_malformed",
            ErrorCode::InviteCodeChecksum => "invite_code_checksum",
            ErrorCode::InviteCodeIsRecoveryKit => "invite_code_is_recovery_kit",
            ErrorCode::RecoveryKitMalformed => "recovery_kit_malformed",
            ErrorCode::RecoveryKitChecksum => "recovery_kit_checksum",
            ErrorCode::RecoveryKitIsInviteCode => "recovery_kit_is_invite_code",
            ErrorCode::PasswordInvalid => "password_invalid",
            ErrorCode::PasswordTooShort => "password_too_short",
            ErrorCode::PasswordTooLong => "password_too_long",
            ErrorCode::PasswordContainsUsername => "password_contains_username",
            ErrorCode::PasswordContainsServiceName => "password_contains_service_name",
            ErrorCode::PasswordTooCommon => "password_too_common",
            ErrorCode::LogChainMismatch => "log_chain_mismatch",
            ErrorCode::LogFork => "log_fork",
            ErrorCode::LogReferenceUnknown => "log_reference_unknown",
            ErrorCode::LogReferenceRegressed => "log_reference_regressed",
            ErrorCode::LogOpIdConflict => "log_op_id_conflict",
            ErrorCode::LogAuthorNotPermitted => "log_author_not_permitted",
            ErrorCode::LogAfterCut => "log_after_cut",
            ErrorCode::LogControlKindUnknown => "log_control_kind_unknown",
            ErrorCode::LogKindNotAccepted => "log_kind_not_accepted",
            ErrorCode::ManifestStale => "manifest_stale",
            ErrorCode::ManifestChangeNotPermitted => "manifest_change_not_permitted",
            ErrorCode::ManifestFork => "manifest_fork",
            ErrorCode::ManifestRateLimited => "manifest_rate_limited",
            ErrorCode::CutStale => "cut_stale",
            ErrorCode::CutBelowHistory => "cut_below_history",
            ErrorCode::CheckpointRegressed => "checkpoint_regressed",
            ErrorCode::CheckpointMismatch => "checkpoint_mismatch",
            ErrorCode::CheckpointNotClosed => "checkpoint_not_closed",
            ErrorCode::CheckpointStateTooLarge => "checkpoint_state_too_large",
            ErrorCode::CheckpointFork => "checkpoint_fork",
            ErrorCode::SpaceStateFull => "space_state_full",
            ErrorCode::ForkProofInvalid => "fork_proof_invalid",
            ErrorCode::GenerationClosed => "generation_closed",
            ErrorCode::PinsFull => "pins_full",
            ErrorCode::SpaceRecipientLimit => "space_recipient_limit",
            ErrorCode::SpaceStreamLimit => "space_stream_limit",
            ErrorCode::KemGenerationMismatch => "kem_generation_mismatch",
            ErrorCode::RotationCommitmentMissing => "rotation_commitment_missing",
            ErrorCode::RotationCommitmentMismatch => "rotation_commitment_mismatch",
            ErrorCode::RotationCommitmentFork => "rotation_commitment_fork",
            ErrorCode::PackageGrantMismatch => "package_grant_mismatch",
            ErrorCode::InviteGrantVoid => "invite_grant_void",
            ErrorCode::InviteExpired => "invite_expired",
            ErrorCode::InviteRevoked => "invite_revoked",
            ErrorCode::InviteAlreadyClaimed => "invite_already_claimed",
            ErrorCode::InviteClaimExpired => "invite_claim_expired",
            ErrorCode::InvitePayloadMalformed => "invite_payload_malformed",
            ErrorCode::InvitePayloadOpenFailed => "invite_payload_open_failed",
        }
    }

    /// The code that `as_str` spells `name`.
    pub fn from_name(name: &str) -> Option<ErrorCode> {
        ErrorCode::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == name)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ErrorCode {}

#[cfg(test)]
mod tests {
    use super::ErrorCode;
    use std::collections::BTreeSet;

    #[test]
    fn codes_are_unique_snake_case_and_round_trip() {
        let names: BTreeSet<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        assert_eq!(names.len(), ErrorCode::ALL.len());
        for code in ErrorCode::ALL {
            let name = code.as_str();
            assert!(
                name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{name}"
            );
            assert_eq!(ErrorCode::from_name(name), Some(*code));
        }
        assert_eq!(ErrorCode::from_name("any_error"), None);
    }

    #[test]
    fn log_codes_of_document_2a_are_registered() {
        for name in [
            "log_chain_mismatch",
            "log_fork",
            "log_reference_unknown",
            "log_reference_regressed",
            "log_op_id_conflict",
            "log_author_not_permitted",
            "log_after_cut",
            "log_control_kind_unknown",
            "log_kind_not_accepted",
            "manifest_stale",
            "manifest_change_not_permitted",
            "manifest_fork",
            "manifest_rate_limited",
            "cut_stale",
            "cut_below_history",
            "checkpoint_regressed",
            "checkpoint_mismatch",
            "checkpoint_not_closed",
            "checkpoint_state_too_large",
            "checkpoint_fork",
            "space_state_full",
            "fork_proof_invalid",
        ] {
            let code = ErrorCode::from_name(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(code.as_str(), name);
        }
    }

    #[test]
    fn log_codes_of_document_2b_part_a_are_registered() {
        for (name, code) in [
            ("generation_closed", ErrorCode::GenerationClosed),
            ("pins_full", ErrorCode::PinsFull),
        ] {
            assert_eq!(ErrorCode::from_name(name), Some(code));
            assert_eq!(code.as_str(), name);
        }
    }

    #[test]
    fn log_codes_of_document_2b_part_b_are_registered() {
        for (name, code) in [
            ("space_recipient_limit", ErrorCode::SpaceRecipientLimit),
            ("space_stream_limit", ErrorCode::SpaceStreamLimit),
            ("kem_generation_mismatch", ErrorCode::KemGenerationMismatch),
            (
                "rotation_commitment_missing",
                ErrorCode::RotationCommitmentMissing,
            ),
            (
                "rotation_commitment_mismatch",
                ErrorCode::RotationCommitmentMismatch,
            ),
            (
                "rotation_commitment_fork",
                ErrorCode::RotationCommitmentFork,
            ),
            ("package_grant_mismatch", ErrorCode::PackageGrantMismatch),
            (
                "key_package_recipient_mismatch",
                ErrorCode::KeyPackageRecipientMismatch,
            ),
            ("invite_grant_void", ErrorCode::InviteGrantVoid),
            ("invite_expired", ErrorCode::InviteExpired),
            ("invite_revoked", ErrorCode::InviteRevoked),
            ("invite_already_claimed", ErrorCode::InviteAlreadyClaimed),
            ("invite_claim_expired", ErrorCode::InviteClaimExpired),
            (
                "invite_payload_malformed",
                ErrorCode::InvitePayloadMalformed,
            ),
            (
                "invite_payload_open_failed",
                ErrorCode::InvitePayloadOpenFailed,
            ),
        ] {
            assert_eq!(ErrorCode::from_name(name), Some(code));
            assert_eq!(code.as_str(), name);
        }
    }
}
