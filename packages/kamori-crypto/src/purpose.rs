//! The table "purpose → minimum algorithm" of document 1. The verifying code
//! passes the purpose from its own code, never from the message; the one
//! exception, the log entry, derives it from the content kind (task 5).

use crate::labels;
use crate::v2::sig::SigAlg;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    AccountIdentity,
    RoutingBinding,
    DeviceCertificate,
    DeviceRevocation,
    MembershipManifest,
    InviteGrant,
    InviteClaim,
    InviteRevocation,
    RotationCommitment,
    PackageGrant,
    Checkpoint,
    LogControl,
    LogEntry,
    OwnershipOffer,
    OwnershipAcceptance,
    RecoveryIntent,
    RecoveryFinalize,
    RecoveryAbort,
    RecoveryProof,
    TrustExport,
}

impl Purpose {
    pub const ALL: &[Purpose] = &[
        Purpose::AccountIdentity,
        Purpose::RoutingBinding,
        Purpose::DeviceCertificate,
        Purpose::DeviceRevocation,
        Purpose::MembershipManifest,
        Purpose::InviteGrant,
        Purpose::InviteClaim,
        Purpose::InviteRevocation,
        Purpose::RotationCommitment,
        Purpose::PackageGrant,
        Purpose::Checkpoint,
        Purpose::LogControl,
        Purpose::LogEntry,
        Purpose::OwnershipOffer,
        Purpose::OwnershipAcceptance,
        Purpose::RecoveryIntent,
        Purpose::RecoveryFinalize,
        Purpose::RecoveryAbort,
        Purpose::RecoveryProof,
        Purpose::TrustExport,
    ];

    /// The label that prefixes the signed message.
    pub fn label(self) -> &'static str {
        match self {
            Purpose::AccountIdentity => labels::SIG_ACCOUNT_IDENTITY,
            Purpose::RoutingBinding => labels::SIG_ROUTING_BINDING,
            Purpose::DeviceCertificate => labels::SIG_DEVICE_CERTIFICATE,
            Purpose::DeviceRevocation => labels::SIG_DEVICE_REVOCATION,
            Purpose::MembershipManifest => labels::SIG_MEMBERSHIP_MANIFEST,
            Purpose::InviteGrant => labels::SIG_INVITE_GRANT,
            Purpose::InviteClaim => labels::SIG_INVITE_CLAIM,
            Purpose::InviteRevocation => labels::SIG_INVITE_REVOCATION,
            Purpose::RotationCommitment => labels::SIG_ROTATION_COMMITMENT,
            Purpose::PackageGrant => labels::SIG_PACKAGE_GRANT,
            Purpose::Checkpoint => labels::SIG_CHECKPOINT,
            Purpose::LogControl => labels::SIG_LOG_CONTROL,
            Purpose::LogEntry => labels::SIG_LOG_ENTRY,
            Purpose::OwnershipOffer => labels::SIG_OWNERSHIP_OFFER,
            Purpose::OwnershipAcceptance => labels::SIG_OWNERSHIP_ACCEPTANCE,
            Purpose::RecoveryIntent => labels::SIG_RECOVERY_INTENT,
            Purpose::RecoveryFinalize => labels::SIG_RECOVERY_FINALIZE,
            Purpose::RecoveryAbort => labels::SIG_RECOVERY_ABORT,
            Purpose::RecoveryProof => labels::SIG_RECOVERY_PROOF,
            Purpose::TrustExport => labels::SIG_TRUST_EXPORT,
        }
    }

    /// The weakest algorithm a signature of this purpose may use. Only the
    /// ordinary log entry accepts Ed25519 alone.
    pub fn min_alg(self) -> SigAlg {
        match self {
            Purpose::LogEntry => SigAlg::Ed25519,
            _ => SigAlg::Hybrid,
        }
    }

    /// The purpose whose label is `label`.
    pub(crate) fn from_label(label: &str) -> Option<Purpose> {
        Purpose::ALL
            .iter()
            .copied()
            .find(|purpose| purpose.label() == label)
    }
}

#[cfg(test)]
mod tests {
    use super::Purpose;
    use crate::labels;
    use crate::v2::sig::SigAlg;

    #[test]
    fn table_matches_the_registry() {
        let labels: Vec<&str> = Purpose::ALL.iter().map(|purpose| purpose.label()).collect();
        assert_eq!(labels, labels::SIG_PURPOSES);
        for purpose in Purpose::ALL {
            assert_eq!(Purpose::from_label(purpose.label()), Some(*purpose));
        }
        let weak: Vec<Purpose> = Purpose::ALL
            .iter()
            .copied()
            .filter(|p| p.min_alg() == SigAlg::Ed25519)
            .collect();
        assert_eq!(weak, [Purpose::LogEntry]);
    }
}
